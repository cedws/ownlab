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

/// Like [`check_free_space`], once `bytes` more are stored.
pub fn check_room(path: &Path, bytes: u64) -> Result<()> {
    let fs = rustix::fs::statvfs(path)?;
    let (size, free) = (fs.f_blocks * fs.f_frsize, fs.f_bavail * fs.f_frsize);
    if free < bytes.saturating_add((size / 20).min(5 << 30)) {
        bail!(
            "this takes up to {} MiB of disk space, and the host has {} MiB left",
            bytes >> 20,
            free >> 20
        );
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

/// Copy a disk image, sharing its blocks with the copy where the filesystem
/// can, and otherwise copying only what isn't a hole. The copy may not be on
/// disk yet when this returns.
pub fn copy_image(from: &Path, to: &Path) -> std::io::Result<()> {
    copy_into(from, &std::fs::File::create(to)?)
}

fn copy_into(from: &Path, dst: &std::fs::File) -> std::io::Result<()> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let src = std::fs::File::open(from)?;
    if rustix::fs::ioctl_ficlone(dst, &src).is_ok() {
        return Ok(());
    }
    let size = src.metadata()?.len();
    dst.set_len(size)?;
    let mut at = 0;
    while at < size {
        let start = match rustix::fs::seek(&src, rustix::fs::SeekFrom::Data(at)) {
            Ok(start) => start,
            // Only a hole is left.
            Err(rustix::io::Errno::NXIO) => break,
            Err(e) => return Err(e.into()),
        };
        let end = rustix::fs::seek(&src, rustix::fs::SeekFrom::Hole(start))?;
        (&src).seek(SeekFrom::Start(start))?;
        (&*dst).seek(SeekFrom::Start(start))?;
        let copied = std::io::copy(&mut (&src).take(end - start), &mut &*dst)?;
        if copied != end - start {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        at = end;
    }
    Ok(())
}

/// Put a copy of the image `from` at `to`, whole or not at all.
///
/// Whoever stops waiting for it, such as an instance that is stopped, gives up
/// on it: nothing changes at `to` from then on, although the copying goes on in
/// the background. Another copy to `to` can be made meanwhile.
pub async fn place_copy(from: &Path, to: &Path) -> Result<()> {
    let copy = tokio::task::spawn_blocking({
        let (from, to) = (from.to_owned(), to.to_owned());
        move || {
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let partial = Partial::create(to.with_extension("partial"))?;
            copy_into(&from, &partial.file)?;
            partial.file.sync_all()?;
            std::io::Result::Ok(partial)
        }
    });
    let place = |copy: std::io::Result<Partial>| std::fs::rename(&copy?.path, to);
    place(copy.await?).with_context(|| format!("copying {} to {}", from.display(), to.display()))
}

/// A file that isn't complete; removed on drop, if it is still at its path.
struct Partial {
    path: PathBuf,
    file: std::fs::File,
}

impl Partial {
    /// A new file, whoever may still be writing to one that was there.
    fn create(path: PathBuf) -> std::io::Result<Self> {
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let file = std::fs::File::create_new(&path)?;
        Ok(Self { path, file })
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt as _;
        let there = std::fs::symlink_metadata(&self.path).map(|m| m.ino());
        if self
            .file
            .metadata()
            .is_ok_and(|m| there.is_ok_and(|i| i == m.ino()))
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Give back the space a file's zeros take, and write the rest to disk.
pub fn sparsify(path: &Path) -> std::io::Result<()> {
    use rustix::fs::FallocateFlags;
    use std::io::Read as _;
    const CHUNK: usize = 64 << 10;
    let file = std::fs::File::options().read(true).write(true).open(path)?;
    let zeros = vec![0; CHUNK];
    let mut buf = vec![0; CHUNK];
    let mut at = 0;
    while at + CHUNK as u64 <= file.metadata()?.len() {
        (&file).read_exact(&mut buf)?;
        if buf == zeros {
            rustix::fs::fallocate(
                &file,
                FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
                at,
                CHUNK as u64,
            )?;
        }
        at += CHUNK as u64;
    }
    file.sync_all()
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
    /// has no image yet; that is not an error. Nor is it if the image was
    /// moved before: then whatever is at `name` is something else.
    pub async fn trash(&self, project: &str, name: &str, id: &str) -> Result<()> {
        let to = self.trash_path(project, id);
        if to.exists() {
            return Ok(());
        }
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

/// Bytes a file takes on the host.
pub fn allocated(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).map_or(0, |m| m.blocks() * 512)
}

async fn rename_if_present(from: &Path, to: &Path) -> Result<()> {
    match tokio::fs::rename(from, to).await {
        // What is recorded once it was moved mustn't be on disk before.
        Ok(()) => {
            for dir in [to.parent(), from.parent()].into_iter().flatten() {
                tokio::fs::File::open(dir).await?.sync_all().await?;
            }
            Ok(())
        }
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

    #[test]
    fn copies_keep_the_contents_and_the_holes() {
        use std::os::unix::fs::FileExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        let file = std::fs::File::create(&a).unwrap();
        file.set_len(8 << 20).unwrap();
        file.write_all_at(b"start", 0).unwrap();
        file.write_all_at(b"middle", (5 << 20) + 3).unwrap();
        copy_image(&a, &b).unwrap();
        let same = std::fs::read(&a).unwrap() == std::fs::read(&b).unwrap();
        assert!(same);
        assert!(allocated(&b) < 1 << 20, "{}", allocated(&b));

        // Written zeros become holes; what isn't zero stays.
        std::fs::write(&b, std::fs::read(&a).unwrap()).unwrap();
        sparsify(&b).unwrap();
        let same = std::fs::read(&a).unwrap() == std::fs::read(&b).unwrap();
        assert!(same);
        assert!(allocated(&b) < 1 << 20, "{}", allocated(&b));

        // Nothing but a hole, and nothing at all.
        for size in [1 << 20, 0] {
            std::fs::File::create(&a).unwrap().set_len(size).unwrap();
            copy_image(&a, &b).unwrap();
            assert_eq!(std::fs::metadata(&b).unwrap().len(), size);
        }
    }

    /// An instance that is stopped while it waits for a copy gives up on it;
    /// the next one makes its own.
    #[tokio::test]
    async fn a_copy_given_up_on_changes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let path = |name: &str| tmp.path().join(name);
        let size = 128 << 20;
        std::fs::write(path("old"), vec![1; size]).unwrap();
        std::fs::write(path("new"), vec![2; 1 << 20]).unwrap();
        let to = path("disk.qcow2");
        let old = path("old");
        let given_up = place_copy(&old, &to);
        let wait = std::time::Duration::from_millis(5);
        assert!(tokio::time::timeout(wait, given_up).await.is_err());
        place_copy(&path("new"), &to).await.unwrap();
        for _ in 0..2 {
            let now = std::fs::read(&to).unwrap();
            assert!(now.len() == 1 << 20 && now.iter().all(|b| *b == 2));
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 3);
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
