//! Block storage for instances.
//!
//! - **Scratch disks**: sparse ext4 images created per instance and deleted
//!   with it. They hold the overlay upper dir (all writes to the container
//!   root filesystem).
//! - **Volumes**: sparse ext4 images under `<data_dir>/volumes/<project>/`,
//!   independent of workloads. A volume is attached to at most one running
//!   instance at a time (enforced by the daemon). A deleted volume's image
//!   moves to `<project>/.trash/<id>.ext4` until it is purged or restored.
//! - **Config disks**: a tiny raw disk carrying the guest config.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ownlab_api::guest::GuestConfig;
use tokio::process::Command;

/// Fail (with [`std::io::ErrorKind::StorageFull`]) when the filesystem at
/// `path` is nearly full: what instances store without a size of its own
/// (S3 objects, pushed images) mustn't take the last of the space, which
/// the daemon's state and everyone's volumes need.
pub fn check_free_space(path: &Path) -> std::io::Result<()> {
    let fs = rustix::fs::statvfs(path)?;
    let reserve = (fs.f_blocks * fs.f_frsize / 20).min(5 << 30);
    if fs.f_bavail * fs.f_frsize < reserve {
        return Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "the host is almost out of disk space",
        ));
    }
    Ok(())
}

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
        .kill_on_drop(true)
        .output()
        .await
        .context("running mkfs.ext4")?;
    if !out.status.success() {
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

    /// Create the volume if it doesn't exist yet, or make its device larger
    /// if `size` has grown (the guest grows the filesystem when it mounts
    /// it). It never shrinks.
    pub async fn ensure(&self, project: &str, name: &str, size: u64) -> Result<PathBuf> {
        let path = self.path(project, name);
        if !path.exists() {
            // Formatted under another name first: a volume that exists is
            // complete, however its creation was interrupted.
            let partial = path.with_extension("partial");
            create_ext4(&self.mkfs, &partial, size, name).await?;
            tokio::fs::File::open(&partial).await?.sync_all().await?;
            tokio::fs::rename(&partial, &path).await?;
        } else if tokio::fs::metadata(&path).await?.len() < size {
            let file = tokio::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .await?;
            file.set_len(size)
                .await
                .with_context(|| format!("growing {}", path.display()))?;
        }
        Ok(path)
    }

    /// Where a deleted volume's image is kept. (Volume names can't start
    /// with `.`, so the directory never clashes with a volume.)
    pub fn trash_path(&self, project: &str, id: &str) -> PathBuf {
        self.dir
            .join(project)
            .join(".trash")
            .join(format!("{id}.ext4"))
    }

    /// Move a volume's image to the trash. A volume that was never attached
    /// has no image yet; that is not an error.
    pub async fn trash(&self, project: &str, name: &str, id: &str) -> Result<()> {
        let to = self.trash_path(project, id);
        if let Some(parent) = to.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        rename_if_present(&self.path(project, name), &to).await
    }

    /// Move a trashed image back, as volume `name`. Refuses to overwrite an
    /// image that is already there.
    pub async fn restore(&self, project: &str, id: &str, name: &str) -> Result<()> {
        let to = self.path(project, name);
        if to.exists() {
            bail!("{} already exists", to.display());
        }
        rename_if_present(&self.trash_path(project, id), &to).await
    }

    /// Move a trashed image back in place of volume `name`'s, if it is in the
    /// trash.
    pub async fn put_back(&self, project: &str, id: &str, name: &str) -> Result<()> {
        rename_if_present(&self.trash_path(project, id), &self.path(project, name)).await
    }

    /// Delete a trashed image for good.
    pub async fn purge(&self, project: &str, id: &str) -> Result<()> {
        remove_if_present(&self.trash_path(project, id)).await
    }

    /// Bytes actually allocated on the host.
    pub fn usage(&self, project: &str, name: &str) -> u64 {
        allocated(&self.path(project, name))
    }

    /// Bytes a trashed image takes on the host.
    pub fn trash_usage(&self, project: &str, id: &str) -> u64 {
        allocated(&self.trash_path(project, id))
    }
}

fn allocated(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).map_or(0, |m| m.blocks() * 512)
}

async fn rename_if_present(from: &Path, to: &Path) -> Result<()> {
    match tokio::fs::rename(from, to).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !from.exists() => Ok(()),
        Err(e) => Err(e).with_context(|| format!("moving {} to {}", from.display(), to.display())),
    }
}

async fn remove_if_present(path: &Path) -> Result<()> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("deleting {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_volume_that_could_not_be_formatted_does_not_exist() {
        let tmp = tempfile::tempdir().unwrap();
        for mkfs in ["/bin/false", "/nonexistent/mkfs"] {
            let store = VolumeStore::new(tmp.path(), mkfs);
            assert!(store.ensure("p", "data", 1 << 20).await.is_err());
            assert!(!store.exists("p", "data"));
        }
    }

    #[tokio::test]
    async fn volumes_grow_and_never_shrink() {
        let tmp = tempfile::tempdir().unwrap();
        let store = VolumeStore::new(tmp.path(), "/bin/false");
        let path = store.path("p", "data");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"precious").unwrap();
        for (size, then) in [(4096, 4096), (1024, 4096)] {
            store.ensure("p", "data", size).await.unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().len(), then);
        }
        assert!(std::fs::read(&path).unwrap().starts_with(b"precious"));
    }

    #[tokio::test]
    async fn trash_restore_purge() {
        let tmp = tempfile::tempdir().unwrap();
        let store = VolumeStore::new(tmp.path(), "/bin/false");
        let live = store.path("p", "data");
        std::fs::create_dir_all(live.parent().unwrap()).unwrap();
        std::fs::write(&live, b"precious").unwrap();

        store.trash("p", "data", "t1").await.unwrap();
        assert!(!live.exists());
        assert_eq!(
            std::fs::read(store.trash_path("p", "t1")).unwrap(),
            b"precious"
        );

        // A new volume of the same name doesn't block restoring under another.
        std::fs::write(&live, b"new").unwrap();
        assert!(store.restore("p", "t1", "data").await.is_err());
        store.restore("p", "t1", "old").await.unwrap();
        assert_eq!(std::fs::read(store.path("p", "old")).unwrap(), b"precious");

        store.trash("p", "old", "t2").await.unwrap();
        store.purge("p", "t2").await.unwrap();
        assert!(!store.trash_path("p", "t2").exists());

        // Never-attached volumes have no image: trashing and purging them
        // works all the same.
        store.trash("p", "never", "t3").await.unwrap();
        store.purge("p", "t3").await.unwrap();
    }
}
