//! Removing cached images nothing uses any more.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;

use crate::{ImageStore, safe_name};

/// What the cache must keep.
#[derive(Debug, Default)]
pub struct InUse {
    /// Images (references, URLs, paths) workloads name.
    pub images: HashSet<String>,
    /// Digests of the images instances run.
    pub digests: HashSet<String>,
    /// VMs' disks, which need the base images they were made from.
    pub vm_disks: Vec<PathBuf>,
}

impl ImageStore {
    /// Delete container and VM images that are neither in use nor were
    /// used in the last `max_age` (a file's modification time says when it
    /// last was). Returns how many. Anything deleted by mistake would only
    /// be downloaded again, except for VMs' base images: if those can't be
    /// told, none is deleted.
    pub async fn gc(&self, used: &InUse, max_age: Duration) -> Result<usize> {
        let mut removed = 0;

        // References, and the digests the used ones point at.
        let names: HashSet<String> = used.images.iter().map(|i| safe_name(i)).collect();
        let mut digests = used.digests.clone();
        for (name, path) in list(&self.oci_dir().join("refs")) {
            if names.contains(&name) || !older(&path, max_age) {
                digests.extend(std::fs::read_to_string(&path).map(|d| d.trim().to_owned()));
            } else {
                std::fs::remove_file(&path)?;
            }
        }
        // By name: a build cut short leaves `<digest>.partial`.
        let mut images: HashMap<String, PathBuf> = list(&self.oci_dir()).collect();
        images.remove("refs");
        for (name, path) in images {
            let digest = name.replacen('-', ":", 1);
            let _building = self.lock(digest.trim_end_matches(".partial")).await;
            let marker = path.join("image.json");
            let last_used = if marker.exists() { &marker } else { &path };
            if !digests.contains(&digest) && older(last_used, max_age) {
                tokio::fs::remove_dir_all(&path).await?;
                tracing::info!(%digest, "removed an unused image");
                removed += 1;
            }
        }

        let mut bases: HashSet<PathBuf> = used.images.iter().map(|i| self.downloaded(i)).collect();
        for disk in &used.vm_disks {
            bases.extend(crate::vm::backing_file(disk)?);
        }
        for (_, path) in list(&self.vm_dir()) {
            if !bases.contains(&path) && older(&path, max_age) {
                tokio::fs::remove_file(&path).await?;
                tracing::info!(path = %path.display(), "removed an unused VM image");
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// The entries of a directory (none if it doesn't exist).
fn list(dir: &Path) -> impl Iterator<Item = (String, PathBuf)> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
}

fn older(path: &Path, age: Duration) -> bool {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().is_ok_and(|a| a > age))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keeps_what_is_used_or_recent() {
        let dir = tempfile::tempdir().unwrap();
        let tools = crate::Tools {
            mkfs_erofs: "mkfs.erofs".into(),
            qemu_img: "qemu-img".into(),
        };
        let store = ImageStore::new(dir.path(), tools);
        let oci = store.oci_dir();
        for (reference, digest) in [("used", "sha256-aa"), ("unused", "sha256-bb")] {
            std::fs::create_dir_all(oci.join("refs")).unwrap();
            std::fs::create_dir_all(oci.join(digest)).unwrap();
            std::fs::write(oci.join(digest).join("image.json"), "{}").unwrap();
            let digest = digest.replace('-', ":");
            std::fs::write(oci.join("refs").join(safe_name(reference)), digest).unwrap();
        }
        // Running, though its reference moved on; and a cut short build.
        std::fs::create_dir_all(oci.join("sha256-cc")).unwrap();
        std::fs::create_dir_all(oci.join("sha256-dd.partial")).unwrap();
        std::fs::create_dir_all(store.vm_dir()).unwrap();
        for url in ["https://used", "https://unused"] {
            std::fs::write(store.downloaded(url), "").unwrap();
        }
        let used = InUse {
            images: ["used".into(), "https://used".into()].into(),
            digests: ["sha256:cc".into()].into(),
            vm_disks: Vec::new(),
        };

        let hour = Duration::from_secs(3600);
        assert_eq!(store.gc(&used, hour).await.unwrap(), 0);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(store.gc(&used, Duration::ZERO).await.unwrap(), 3);
        let mut left: Vec<String> = list(&oci).map(|(n, _)| n).collect();
        left.sort();
        assert_eq!(left, ["refs", "sha256-aa", "sha256-cc"]);
        assert!(store.downloaded("https://used").exists());
        assert!(!store.downloaded("https://unused").exists());
        assert_eq!(list(&oci.join("refs")).count(), 1);
    }
}
