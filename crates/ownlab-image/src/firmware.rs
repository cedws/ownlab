//! UEFI firmware for full VMs.
//!
//! When `firmware` isn't configured, the daemon uses the firmware published
//! by cloud-hypervisor's edk2 fork. The release and each file's SHA-256 are
//! pinned here, so a download is only used if it is exactly the file this
//! build was tested with; moving to a newer release is a code change.

use std::path::PathBuf;

use anyhow::{Result, bail};

use crate::ImageStore;
use crate::pinned::Asset;

/// The pinned release of <https://github.com/cloud-hypervisor/edk2>.
const RELEASE: &str = "ch-97eeb7b09";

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

impl ImageStore {
    /// The UEFI firmware for this architecture, downloaded and verified on
    /// first use and cached under `<images>/firmware/<release>/`.
    pub async fn firmware(&self) -> Result<PathBuf> {
        let Some(asset) = ASSET else {
            bail!("there is no prebuilt UEFI firmware for this architecture");
        };
        let url = format!(
            "https://github.com/cloud-hypervisor/edk2/releases/download/{RELEASE}/{}",
            asset.name
        );
        let dir = self.dir.join("firmware").join(RELEASE);
        self.pinned("UEFI firmware", &dir, &asset, &url, MAX_SIZE)
            .await
    }
}
