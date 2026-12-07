//! Block storage for instances.
//!
//! - **Scratch disks**: sparse ext4 images created per instance and deleted
//!   with it. They hold the overlay upper dir (all writes to the container
//!   root filesystem).
//! - **Volumes**: sparse ext4 images under `<data_dir>/volumes/<project>/`,
//!   independent of workloads. A volume is attached to at most one running
//!   instance at a time (enforced by the daemon).
//! - **Config disks**: a tiny raw disk carrying the guest config.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ownlab_api::guest::GuestConfig;
use tokio::process::Command;

/// Create a sparse file of `size` bytes and format it as ext4.
pub async fn create_ext4(mkfs: &Path, path: &Path, size: u64, label: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let file = tokio::fs::File::create(path)
        .await
        .with_context(|| format!("creating {}", path.display()))?;
    file.set_len(size).await?;
    drop(file);

    let label: String = label.chars().take(16).collect();
    let out = Command::new(mkfs)
        .args([
            "-q",
            "-F",
            "-L",
            &label,
            "-E",
            "lazy_itable_init=1,lazy_journal_init=1",
        ])
        .arg(path)
        .output()
        .await
        .context("running mkfs.ext4")?;
    if !out.status.success() {
        let _ = tokio::fs::remove_file(path).await;
        bail!("mkfs.ext4 failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

/// Write the guest config disk: 8-byte LE length, JSON, padded to 512.
pub async fn write_config_disk(path: &Path, config: &GuestConfig) -> Result<()> {
    let json = serde_json::to_vec(config)?;
    let mut data = Vec::with_capacity(json.len() + 520);
    data.extend_from_slice(&(json.len() as u64).to_le_bytes());
    data.extend_from_slice(&json);
    data.resize(data.len().div_ceil(512) * 512, 0);
    tokio::fs::write(path, data).await?;
    Ok(())
}

/// Persistent volumes.
#[derive(Debug, Clone)]
pub struct VolumeStore {
    dir: PathBuf,
    mkfs: PathBuf,
}

impl VolumeStore {
    pub fn new(dir: impl Into<PathBuf>, mkfs: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            mkfs: mkfs.into(),
        }
    }

    pub fn path(&self, project: &str, name: &str) -> PathBuf {
        self.dir.join(project).join(format!("{name}.ext4"))
    }

    pub fn exists(&self, project: &str, name: &str) -> bool {
        self.path(project, name).exists()
    }

    /// Create the volume if it doesn't exist yet.
    pub async fn ensure(&self, project: &str, name: &str, size: u64) -> Result<PathBuf> {
        let path = self.path(project, name);
        if !path.exists() {
            create_ext4(&self.mkfs, &path, size, name).await?;
        }
        Ok(path)
    }

    pub async fn delete(&self, project: &str, name: &str) -> Result<()> {
        match tokio::fs::remove_file(self.path(project, name)).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Bytes actually allocated on the host.
    pub fn usage(&self, project: &str, name: &str) -> u64 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(self.path(project, name)).map_or(0, |m| m.blocks() * 512)
    }
}
