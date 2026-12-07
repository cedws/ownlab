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
}

impl ImageStore {
    /// Download (once) and inspect a VM image given as a URL or local path.
    pub async fn fetch_vm_image(&self, source: &str) -> Result<VmImage> {
        let path = if source.starts_with("http://") || source.starts_with("https://") {
            let lock = self.lock_for(source).await;
            let _guard = lock.lock().await;
            let dir = self.dir.join("vm");
            tokio::fs::create_dir_all(&dir).await?;
            let path = dir.join(format!("{}.img", safe_name(source)));
            if !path.exists() {
                download(source, &path).await?;
            }
            path
        } else {
            let p = PathBuf::from(source);
            if !p.is_file() {
                bail!("VM image {source} is neither a URL nor an existing file");
            }
            p
        };
        let info = self.image_info(&path).await?;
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
        let out = Command::new(&self.tools.qemu_img)
            .args(["create", "-q", "-f", "qcow2", "-F", &base.format, "-b"])
            .arg(&base.path)
            .arg(disk)
            .arg(size.to_string())
            .output()
            .await
            .context("running qemu-img create")?;
        if !out.status.success() {
            bail!("qemu-img create: {}", String::from_utf8_lossy(&out.stderr));
        }
        Ok(())
    }
}

async fn download(url: &str, dest: &Path) -> Result<()> {
    tracing::info!(%url, "downloading VM image");
    let partial = dest.with_extension("partial");
    let resp = reqwest::get(url).await?.error_for_status()?;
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
