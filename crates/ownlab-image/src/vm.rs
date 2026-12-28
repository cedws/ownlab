//! VM base images and per-VM disks.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use serde::Deserialize;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::{ImageStore, safe_name};

/// A downloaded VM base image.
#[derive(Debug, Clone)]
pub struct VmImage {
    pub path: PathBuf,
    /// `raw` or `qcow2`.
    pub format: String,
    pub virtual_size: u64,
}

#[derive(Debug, Deserialize)]
struct QemuImgInfo {
    format: String,
    #[serde(rename = "virtual-size")]
    virtual_size: u64,
    #[serde(rename = "backing-filename")]
    backing_filename: Option<String>,
    #[serde(rename = "format-specific")]
    format_specific: Option<serde_json::Value>,
}

impl QemuImgInfo {
    /// Refuse images that would make the VMM read other host files.
    ///
    /// Per-VM disks are qcow2 overlays opened with `backing_files=on`, so
    /// cloud-hypervisor follows the whole backing chain. A base image that
    /// names its own backing file or an external data file (e.g. a
    /// downloaded qcow2 pointing at `~/.ssh/id_ed25519`) would expose that
    /// host file to the guest. Only formats cloud-hypervisor can back a
    /// qcow2 overlay with are accepted.
    fn check_self_contained(&self, source: &str) -> Result<()> {
        if !matches!(self.format.as_str(), "raw" | "qcow2") {
            bail!(
                "VM image {source} is in {} format; only raw and qcow2 images are supported",
                self.format
            );
        }
        if let Some(backing) = &self.backing_filename {
            bail!("VM image {source} refers to a backing file ({backing}); use a standalone image");
        }
        let data_file = self
            .format_specific
            .as_ref()
            .and_then(|f| f.pointer("/data/data-file"))
            .and_then(serde_json::Value::as_str);
        if let Some(file) = data_file {
            bail!(
                "VM image {source} refers to an external data file ({file}); use a standalone image"
            );
        }
        Ok(())
    }
}

impl ImageStore {
    pub(crate) fn vm_dir(&self) -> PathBuf {
        self.dir.join("vm")
    }

    /// Where the image at a URL is kept.
    pub(crate) fn downloaded(&self, url: &str) -> PathBuf {
        self.vm_dir().join(format!("{}.img", safe_name(url)))
    }

    /// Download (once) and inspect a VM image given as a URL or local path.
    pub async fn fetch_vm_image(&self, source: &str) -> Result<VmImage> {
        let path = if source.starts_with("http://") || source.starts_with("https://") {
            let _guard = self.lock(source).await;
            tokio::fs::create_dir_all(self.vm_dir()).await?;
            let path = self.downloaded(source);
            if !path.exists() {
                download(source, &path).await?;
            }
            // In use: see `gc`.
            crate::touch(&path);
            path
        } else {
            let p = PathBuf::from(source);
            if !p.is_file() {
                bail!("VM image {source} is neither a URL nor an existing file");
            }
            p
        };
        let info = self.image_info(&path).await?;
        info.check_self_contained(source)?;
        Ok(VmImage {
            path,
            format: info.format,
            virtual_size: info.virtual_size,
        })
    }

    async fn image_info(&self, path: &Path) -> Result<QemuImgInfo> {
        let out = Command::new(&self.tools.qemu_img)
            .args(["info", "--output=json", "-U"])
            .arg(path)
            .kill_on_drop(true)
            .output()
            .await
            .context("running qemu-img info")?;
        if !out.status.success() {
            bail!("qemu-img info: {}", String::from_utf8_lossy(&out.stderr));
        }
        Ok(serde_json::from_slice(&out.stdout)?)
    }

    /// Create a copy-on-write qcow2 disk on top of `base`, grown to `size`
    /// bytes if that is larger than the image.
    pub async fn create_vm_disk(
        &self,
        base: &VmImage,
        disk: &Path,
        size: Option<u64>,
    ) -> Result<()> {
        let size = size.unwrap_or(0).max(base.virtual_size);
        // Under another name until it's complete.
        let partial = disk.with_extension("partial");
        let out = Command::new(&self.tools.qemu_img)
            .args(["create", "-q", "-f", "qcow2", "-F", &base.format, "-b"])
            .arg(&base.path)
            .arg(&partial)
            .arg(size.to_string())
            .kill_on_drop(true)
            .output()
            .await
            .context("running qemu-img create")?;
        if !out.status.success() {
            bail!("qemu-img create: {}", String::from_utf8_lossy(&out.stderr));
        }
        tokio::fs::rename(&partial, disk).await?;
        Ok(())
    }

    /// Grow a VM's disk to `size` bytes, if it is smaller (cloud-init grows
    /// the root filesystem when the VM boots). `disk` must have passed
    /// [`vm_disk_base`](Self::vm_disk_base): `qemu-img` opens its base.
    pub async fn grow_vm_disk(&self, disk: &Path, size: u64) -> Result<()> {
        let (current, features) =
            size_and_features(disk).with_context(|| format!("reading {}", disk.display()))?;
        if size <= current {
            return Ok(());
        }
        // The VM can write this header, and with a feature such as an
        // external data file `qemu-img` would change other files. Disks are
        // made with none; the lowest bit only says it wasn't closed cleanly.
        if features & !1 != 0 {
            bail!("{} has unexpected qcow2 features", disk.display());
        }
        let out = Command::new(&self.tools.qemu_img)
            .args(["resize", "-q", "-f", "qcow2"])
            .arg(disk)
            .arg(size.to_string())
            .kill_on_drop(true)
            .output()
            .await
            .context("running qemu-img resize")?;
        if !out.status.success() {
            bail!("qemu-img resize: {}", String::from_utf8_lossy(&out.stderr));
        }
        Ok(())
    }

    /// The base image a per-VM disk was made from, which stays the disk's
    /// even if the VM's `image` changes. `source` is that image now.
    ///
    /// The VMM is granted access to this file, and the VMM can write the
    /// disk that names it, so only a file it could have had anyway is
    /// accepted: a downloaded image, or `source`.
    pub fn vm_disk_base(&self, disk: &Path, source: &str) -> Result<PathBuf> {
        let base = backing_file(disk)
            .with_context(|| format!("reading {}", disk.display()))?
            .with_context(|| format!("{} has no base image", disk.display()))?;
        if base.parent() != Some(&self.vm_dir()) && base != Path::new(source) {
            bail!(
                "the VM's disk was made from {}, which is no longer its image; set `image` back, \
                 or recreate the VM to start over from {source}",
                base.display()
            );
        }
        if !base.is_file() {
            bail!(
                "the VM's disk needs its base image {}, which is gone",
                base.display()
            );
        }
        Ok(base)
    }
}

/// The backing file a qcow2 disk's header names. Read here rather than by
/// `qemu-img`, which would open whatever files the disk says.
pub(crate) fn backing_file(disk: &Path) -> std::io::Result<Option<PathBuf>> {
    use std::os::unix::{ffi::OsStringExt as _, fs::FileExt as _};
    // Magic, version, then where the name is and its length, big-endian.
    let mut header = [0u8; 20];
    let file = std::fs::File::open(disk)?;
    file.read_exact_at(&mut header, 0)?;
    let number = |bytes: &[u8]| bytes.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
    let (offset, len) = (number(&header[8..16]), number(&header[16..]));
    // The format allows names of up to 1023 bytes.
    if !header.starts_with(b"QFI\xfb") || len > 1023 {
        return Err(std::io::Error::other("not a qcow2 disk"));
    }
    if offset == 0 || len == 0 {
        return Ok(None);
    }
    let mut name = vec![0; usize::try_from(len).unwrap_or_default()];
    file.read_exact_at(&mut name, offset)?;
    Ok(Some(std::ffi::OsString::from_vec(name).into()))
}

/// The virtual size in a qcow2 disk's header, and its incompatible
/// features.
fn size_and_features(disk: &Path) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::FileExt as _;
    let mut header = [0u8; 80];
    std::fs::File::open(disk)?.read_exact_at(&mut header, 0)?;
    let number = |at: usize| {
        header[at..at + 8]
            .iter()
            .fold(0u64, |n, b| n << 8 | u64::from(*b))
    };
    // Version 2 has no features: other fields follow.
    if !header.starts_with(b"QFI\xfb\0\0\0\x03") {
        return Err(std::io::Error::other("not a version 3 qcow2 disk"));
    }
    Ok((number(24), number(72)))
}

async fn download(url: &str, dest: &Path) -> Result<()> {
    tracing::info!(%url, "downloading VM image");
    let partial = dest.with_extension("partial");
    let resp = crate::pinned::get(url).await?;
    let total = resp.content_length();
    let mut file = tokio::fs::File::create(&partial).await?;
    let mut stream = resp.bytes_stream();
    let mut done: u64 = 0;
    let mut last_report = 0;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        file.write_all(&chunk).await?;
        done += chunk.len() as u64;
        if done - last_report > 64 << 20 {
            last_report = done;
            tracing::info!(%url, mib = done >> 20, total_mib = total.map(|t| t >> 20), "downloading");
        }
    }
    file.sync_all().await?;
    tokio::fs::rename(&partial, dest).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(json: &str) -> QemuImgInfo {
        serde_json::from_str(json).unwrap()
    }

    fn store(dir: &Path) -> ImageStore {
        let tools = crate::Tools {
            mkfs_erofs: "mkfs.erofs".into(),
            qemu_img: "qemu-img".into(),
        };
        let store = ImageStore::new(dir, tools);
        std::fs::create_dir_all(store.vm_dir()).unwrap();
        store
    }

    /// Make a disk whose header names `base`.
    fn write_disk(disk: &Path, base: &Path) {
        let name = base.as_os_str().as_encoded_bytes();
        let mut data = b"QFI\xfb\0\0\0\x03".to_vec();
        data.extend(64u64.to_be_bytes());
        data.extend(u32::try_from(name.len()).unwrap().to_be_bytes());
        data.resize(64, 0);
        data.extend(name);
        std::fs::write(disk, data).unwrap();
    }

    /// The model is `proofs/Ownlab/Disks.lean`.
    #[test]
    fn base_images_are_accepted_as_the_model_says() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let disk = dir.path().join("0.qcow2");
        let at = |p: &str| p.replace('@', dir.path().to_str().unwrap());
        for f in ["@/vm/a.img", "@/vm/b.img", "@/local.img", "@/secret"] {
            std::fs::write(at(f), "").unwrap();
        }
        for line in include_str!("../testdata/disks.txt").lines().skip(2) {
            let l: Vec<&str> = line.split(' ').collect();
            write_disk(&disk, Path::new(&at(l[0])));
            let got = store.vm_disk_base(&disk, &at(l[1])).is_ok();
            assert_eq!(got.to_string(), l[3], "{line}");
        }
    }

    #[test]
    fn a_disk_keeps_only_base_images_it_may_have() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let disk = dir.path().join("0.qcow2");
        let backed_by = |base: &Path| write_disk(&disk, base);
        let downloaded = store.downloaded("https://old");
        let local = dir.path().join("local.img");
        let secret = dir.path().join("secret");
        for f in [&downloaded, &local, &secret] {
            std::fs::write(f, "").unwrap();
        }

        backed_by(&downloaded);
        assert_eq!(
            store.vm_disk_base(&disk, "https://new").unwrap(),
            downloaded
        );
        backed_by(&local);
        assert_eq!(
            store.vm_disk_base(&disk, local.to_str().unwrap()).unwrap(),
            local
        );
        assert!(store.vm_disk_base(&disk, "https://new").is_err());
        backed_by(&secret);
        assert!(store.vm_disk_base(&disk, "https://new").is_err());
        backed_by(&store.vm_dir().join("../../secret"));
        assert!(store.vm_disk_base(&disk, "https://new").is_err());
        std::fs::write(&disk, "junk that isn't a disk at all").unwrap();
        assert!(store.vm_disk_base(&disk, "https://new").is_err());
    }

    #[test]
    fn standalone_images_are_accepted() {
        let raw = info(r#"{"format":"raw","virtual-size":1024}"#);
        raw.check_self_contained("raw.img").unwrap();
        let qcow2 = info(
            r#"{"format":"qcow2","virtual-size":1024,
                "format-specific":{"type":"qcow2","data":{"compat":"1.1"}}}"#,
        );
        qcow2.check_self_contained("q.qcow2").unwrap();
    }

    #[test]
    fn images_referring_to_host_files_are_rejected() {
        let backing = info(
            r#"{"format":"qcow2","virtual-size":1024,
                "backing-filename":"/home/u/.ssh/id_ed25519","backing-filename-format":"raw"}"#,
        );
        assert!(backing.check_self_contained("evil").is_err());
        let data_file = info(
            r#"{"format":"qcow2","virtual-size":1024,
                "format-specific":{"type":"qcow2","data":{"data-file":"/etc/passwd"}}}"#,
        );
        assert!(data_file.check_self_contained("evil").is_err());
        let vmdk = info(r#"{"format":"vmdk","virtual-size":1024}"#);
        assert!(vmdk.check_self_contained("evil").is_err());
    }
}
