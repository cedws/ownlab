//! Image management.
//!
//! - **Container images** ([`ImageStore::pull_container`]): pulled from OCI
//!   registries (or, with [`ImageStore::build_local`], read from ownlab's
//!   own registry without a download), layers merged into one tar stream (whiteouts applied), and
//!   turned into a read-only EROFS image with `mkfs.erofs --tar`. Ownership
//!   and modes come from the tar headers, so no host UID mapping is needed.
//!   Images are content-addressed by manifest digest and shared.
//! - **VM images** ([`ImageStore::fetch_vm_image`]): raw or qcow2 cloud images,
//!   downloaded once and used as qcow2 backing files for per-VM disks.
//! - **UEFI firmware** ([`ImageStore::firmware`]): cloud-hypervisor's edk2
//!   build for full VMs, pinned by release and SHA-256.
//! - **Guest kernel** ([`ImageStore::kernel`]): an ownlab-kernel release for
//!   container microVMs, pinned by release and SHA-256.
//! - **Initramfs** ([`initrd::build`]): the guest init (this very binary)
//!   plus the kernel modules it needs.

mod firmware;
pub mod initrd;
mod kernel;
mod layers;
mod oci;
mod pinned;
mod vm;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

pub use vm::VmImage;

/// External tools used by the image store.
#[derive(Debug, Clone)]
pub struct Tools {
    pub mkfs_erofs: PathBuf,
    pub qemu_img: PathBuf,
}

/// The runtime configuration of a container image (subset of the OCI
/// image config that ownlab uses).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImageConfig {
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub workdir: String,
    pub user: String,
}

/// A container image ready to boot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerImage {
    pub reference: String,
    /// Manifest digest (`sha256:...`).
    pub digest: String,
    /// The EROFS root filesystem.
    pub rootfs: PathBuf,
    pub config: ImageConfig,
    /// How the rootfs was built ([`IMAGE_FORMAT`] when current).
    #[serde(default)]
    pub format: u32,
}

/// A container image whose blobs are files on this host (in ownlab's own
/// registry), for [`ImageStore::build_local`].
#[derive(Debug, Clone)]
pub struct LocalImage {
    /// Digest of the (platform-specific) image manifest.
    pub digest: String,
    /// The image config blob.
    pub config_json: String,
    /// Layer blobs, bottom first, with their media types.
    pub layers: Vec<(PathBuf, String)>,
}

/// Bumped when cached root filesystems should be rebuilt on the next pull:
/// 1 keeps the files' modification times (0 set them all to 1970).
pub const IMAGE_FORMAT: u32 = 1;

/// On-disk image cache under `<data_dir>/images`.
#[derive(Debug, Clone)]
pub struct ImageStore {
    dir: PathBuf,
    tools: Tools,
    /// Serializes concurrent pulls of the same reference.
    locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

impl ImageStore {
    pub fn new(dir: impl Into<PathBuf>, tools: Tools) -> Self {
        Self {
            dir: dir.into(),
            tools,
            locks: Arc::default(),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    async fn lock_for(&self, key: &str) -> Arc<Mutex<()>> {
        let mut locks = self.locks.lock().await;
        Arc::clone(locks.entry(key.to_owned()).or_default())
    }
}

/// Filesystem-safe name for an arbitrary string (a reference or URL).
pub(crate) fn safe_name(s: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(s.as_bytes()))[..32].to_owned()
}
