//! The guest kernel for container microVMs.
//!
//! When `kernel` isn't configured, the daemon uses a release of
//! <https://github.com/cedws/ownlab-kernel>, a kernel with exactly what the
//! guest init needs built in (so no modules). The release and each file's
//! SHA-256 (from its `SHA256SUMS`) are pinned here, so a download is only
//! used if it is exactly the kernel this build was tested with; moving to a
//! newer release is a code change.

use std::path::PathBuf;

use anyhow::{Result, bail};

use crate::ImageStore;
use crate::pinned::Asset;

/// The pinned release of ownlab-kernel.
const RELEASE: &str = "v6.18.67";

/// cloud-hypervisor boots an ELF `vmlinux` on `x86_64` (PVH entry point).
#[cfg(target_arch = "x86_64")]
const ASSET: Option<Asset> = Some(Asset {
    name: "vmlinux-x86_64",
    sha256: "d9928e08973843dff031c63ee2ad8ba534ff8f64b0a4afed893dfd0f13f9b8e1",
});

/// ...and an uncompressed `Image` on `aarch64`.
#[cfg(target_arch = "aarch64")]
const ASSET: Option<Asset> = Some(Asset {
    name: "Image-aarch64",
    sha256: "27eda19288ca4e7a9a291c741c2ed073ff8d85b0f0a08370a3a7d76a3c849a07",
});

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const ASSET: Option<Asset> = None;

/// The kernels are around 20 MiB; refuse anything much larger.
const MAX_SIZE: usize = 96 << 20;

impl ImageStore {
    /// The guest kernel for this architecture, downloaded and verified on
    /// first use and cached under `<images>/kernel/<release>/`.
    pub async fn kernel(&self) -> Result<PathBuf> {
        let Some(asset) = ASSET else {
            bail!("there is no prebuilt guest kernel for this architecture");
        };
        let url = format!(
            "https://github.com/cedws/ownlab-kernel/releases/download/{RELEASE}/{}",
            asset.name
        );
        let dir = self.dir.join("kernel").join(RELEASE);
        self.pinned("guest kernel", &dir, &asset, &url, MAX_SIZE)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Downloads the pinned kernel: `cargo test -p ownlab-image -- --ignored`.
    #[tokio::test]
    #[ignore = "downloads the kernel"]
    async fn downloads_the_pinned_kernel() {
        let dir = tempfile::tempdir().unwrap();
        let tools = crate::Tools {
            mkfs_erofs: "mkfs.erofs".into(),
            qemu_img: "qemu-img".into(),
        };
        let store = ImageStore::new(dir.path(), tools);
        let path = store.kernel().await.unwrap();
        assert!(path.ends_with(ASSET.unwrap().name));
        // Cached: the second call doesn't download.
        assert_eq!(store.kernel().await.unwrap(), path);
    }
}
