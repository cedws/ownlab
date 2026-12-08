//! UEFI firmware for full VMs.
//!
//! When `firmware` isn't configured, the daemon uses the firmware published
//! by cloud-hypervisor's edk2 fork. The release and each file's SHA-256 are
//! pinned here, so a download is only used if it is exactly the file this
//! build was tested with; moving to a newer release is a code change.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::ImageStore;

/// The pinned release of <https://github.com/cloud-hypervisor/edk2>.
const RELEASE: &str = "ch-97eeb7b09";

/// One firmware file of [`RELEASE`].
#[derive(Debug)]
struct Asset {
    name: &'static str,
    sha256: &'static str,
}

/// `OvmfPkg/CloudHv/CloudHvX64.dsc`.
#[cfg(target_arch = "x86_64")]
const ASSET: Option<Asset> = Some(Asset {
    name: "CLOUDHV.fd",
    sha256: "dc2fc8f0e43b96712d9fccc52a3a590769606412b3e1bc911d217addd3bef624",
});

/// `ArmVirtPkg/ArmVirtCloudHv.dsc`.
#[cfg(target_arch = "aarch64")]
const ASSET: Option<Asset> = Some(Asset {
    name: "CLOUDHV_EFI.fd",
    sha256: "13cf4eddc44f3fac4e223b54bcf958de99539297fee8b61cca2605ab5b5009fb",
});

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const ASSET: Option<Asset> = None;

/// Firmware images are a few MiB; refuse anything much larger.
const MAX_SIZE: usize = 32 << 20;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl ImageStore {
    /// The UEFI firmware for this architecture, downloaded and verified on
    /// first use and cached under `<images>/firmware/<release>/`.
    pub async fn firmware(&self) -> Result<PathBuf> {
        let Some(asset) = ASSET else {
            bail!("there is no prebuilt UEFI firmware for this architecture");
        };
        let dir = self.dir.join("firmware").join(RELEASE);
        let path = dir.join(asset.name);
        let lock = self.lock_for(&path.to_string_lossy()).await;
        let _guard = lock.lock().await;

        // Re-check the cached copy: it is small, and a damaged file would
        // otherwise make every VM fail to boot.
        if let Ok(cached) = tokio::fs::read(&path).await {
            if sha256_hex(&cached) == asset.sha256 {
                return Ok(path);
            }
            tracing::warn!(path = %path.display(), "cached UEFI firmware is damaged; downloading it again");
        }

        let url = format!(
            "https://github.com/cloud-hypervisor/edk2/releases/download/{RELEASE}/{}",
            asset.name
        );
        tracing::info!(%url, "downloading UEFI firmware");
        let bytes = fetch(&url)
            .await
            .with_context(|| format!("downloading {url}"))?;
        let digest = sha256_hex(&bytes);
        if digest != asset.sha256 {
            bail!(
                "{url} has SHA-256 {digest}, expected {}; not using it",
                asset.sha256
            );
        }

        tokio::fs::create_dir_all(&dir).await?;
        let partial = path.with_extension("partial");
        let mut file = tokio::fs::File::create(&partial).await?;
        file.write_all(&bytes).await?;
        file.sync_all().await?;
        tokio::fs::rename(&partial, &path).await?;
        Ok(path)
    }
}

/// GET `url` into memory, up to [`MAX_SIZE`] bytes.
async fn fetch(url: &str) -> Result<Vec<u8>> {
    let resp = reqwest::get(url).await?.error_for_status()?;
    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        body.extend_from_slice(&chunk?);
        if body.len() > MAX_SIZE {
            bail!("larger than {} MiB", MAX_SIZE >> 20);
        }
    }
    Ok(body)
}
