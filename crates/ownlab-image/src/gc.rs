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

        // By name, not path: disks name the directory that ownlab's data was
        // in when they were made, and it may have been moved since.
        let name = |path: PathBuf| Some(path.file_name()?.to_string_lossy().into_owned());
        let bases = used.images.iter().map(|i| self.downloaded(i));
        let mut bases: HashSet<String> = bases.filter_map(name).collect();
        for disk in &used.vm_disks {
            bases.extend(crate::vm::backing_file(disk)?.and_then(name));
        }
        for (file, path) in list(&self.vm_dir()) {
            if !bases.contains(&file) && older(&path, max_age) {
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

    /// A qcow2 disk's header, with the base image it names.
    fn disk(base: &Path) -> Vec<u8> {
        let name = base.as_os_str().as_encoded_bytes();
        let mut data = b"QFI\xfb\0\0\0\x03".to_vec();
        data.extend(64u64.to_be_bytes());
        data.extend(u32::try_from(name.len()).unwrap().to_be_bytes());
        data.resize(64, 0);
        data.extend(name);
        data
    }

    /// Without its base a disk is lost, and the image's URL may lead to
    /// another one by now.
    #[tokio::test]
    async fn keeps_the_base_of_a_disk_that_was_moved_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let tools = crate::Tools {
            mkfs_erofs: "mkfs.erofs".into(),
            qemu_img: "qemu-img".into(),
        };
        let store = ImageStore::new(dir.path(), tools);
        std::fs::create_dir_all(store.vm_dir()).unwrap();
        let base = store.downloaded("https://old");
        std::fs::write(&base, "").unwrap();
        let file = dir.path().join("0.qcow2");
        let before = Path::new("/before/images/vm").join(base.file_name().unwrap());
        std::fs::write(&file, disk(&before)).unwrap();
        let used = InUse {
            vm_disks: vec![file],
            ..InUse::default()
        };
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(store.gc(&used, Duration::ZERO).await.unwrap(), 0);
        assert!(base.exists());
    }

    /// The model is `proofs/Ownlab/Images.lean`.
    #[tokio::test]
    async fn collects_as_the_model_says() {
        const HOUR: u64 = 3600;
        let items = |l: &'static str| l.split(',').filter(|i| *i != "none");
        let cases = include_str!("../testdata/images.txt").split("case ");
        for case in cases.skip(1) {
            let dir = tempfile::tempdir().unwrap();
            let tools = crate::Tools {
                mkfs_erofs: "mkfs.erofs".into(),
                qemu_img: "qemu-img".into(),
            };
            let store = ImageStore::new(dir.path(), tools);
            let (oci, refs) = (store.oci_dir(), store.oci_dir().join("refs"));
            std::fs::create_dir_all(&refs).unwrap();
            std::fs::create_dir_all(store.vm_dir()).unwrap();
            let age = |path: &Path, hours: &str| {
                let hours: u64 = hours.parse().unwrap();
                let then = std::time::SystemTime::now() - Duration::from_secs(hours * HOUR);
                std::fs::File::open(path)
                    .unwrap()
                    .set_modified(then)
                    .unwrap();
            };
            let l: Vec<&str> = case.lines().collect();

            // What there is: references, images, and base images.
            let there: Vec<&str> = l[1].split(' ').collect();
            for r in items(there[0]) {
                let w: Vec<&str> = r.split('=').collect();
                let file = refs.join(safe_name(w[0]));
                std::fs::write(&file, format!("sha256:{}", w[1])).unwrap();
                age(&file, w[2]);
            }
            for i in items(there[1]) {
                let (digest, hours) = i.split_once('=').unwrap();
                let image = oci.join(format!("sha256-{digest}"));
                std::fs::create_dir(&image).unwrap();
                if !digest.ends_with(".partial") {
                    std::fs::write(image.join("image.json"), "{}").unwrap();
                    age(&image.join("image.json"), hours);
                }
                age(&image, hours);
            }
            for b in items(there[2]) {
                let (url, hours) = b.split_once('=').unwrap();
                std::fs::write(store.downloaded(url), "").unwrap();
                age(&store.downloaded(url), hours);
            }

            // What is used: names, digests, and disks.
            let need: Vec<&str> = l[2].split(' ').collect();
            let mut used = InUse {
                images: items(need[0]).map(str::to_owned).collect(),
                digests: items(need[1]).map(|d| format!("sha256:{d}")).collect(),
                vm_disks: Vec::new(),
            };
            for (n, d) in items(need[2]).enumerate() {
                let data = match d.split_once(':') {
                    None => "junk that isn't a disk at all".into(),
                    Some((at, url)) => {
                        let base = store.downloaded(url);
                        match at {
                            "here" => disk(&base),
                            _ => disk(&Path::new("/before").join(base.file_name().unwrap())),
                        }
                    }
                };
                let file = dir.path().join(format!("{n}.qcow2"));
                std::fs::write(&file, data).unwrap();
                used.vm_disks.push(file);
            }

            let done = store.gc(&used, Duration::from_secs(10 * HOUR)).await;
            let left = |dir: &Path, all: &'static str, file: &dyn Fn(&str) -> String| {
                let there: HashSet<String> = list(dir).map(|(n, _)| n).collect();
                let names = items(all).map(|i| i.split('=').next().unwrap());
                let names: Vec<&str> = names.filter(|n| there.contains(&file(n))).collect();
                if names.is_empty() {
                    "none".to_owned()
                } else {
                    names.join(",")
                }
            };
            let after = [
                left(&refs, there[0], &safe_name),
                left(&oci, there[1], &|d| format!("sha256-{d}")),
                left(&store.vm_dir(), there[2], &|u| {
                    format!("{}.img", safe_name(u))
                }),
                done.map_or_else(|_| "failed".into(), |n| n.to_string()),
            ];
            assert_eq!(after.join(" "), l[3], "{case}");
        }
    }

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
