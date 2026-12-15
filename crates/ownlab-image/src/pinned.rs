//! Files the daemon downloads on first use and pins by SHA-256: a download
//! is only used if it is exactly the file this build was tested with.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::ImageStore;

/// A file of a pinned release.
#[derive(Debug)]
pub(crate) struct Asset {
    pub name: &'static str,
    pub sha256: &'static str,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl ImageStore {
    /// `asset`, cached as `dir/<name>`: checked against its SHA-256 on each
    /// call (the cached copy may be damaged), and downloaded from `url`
    /// (into memory, up to `max_size` bytes) when it's missing or wrong.
    /// `what` names it in logs and errors.
    pub(crate) async fn pinned(
        &self,
        what: &str,
        dir: &Path,
        asset: &Asset,
        url: &str,
        max_size: usize,
    ) -> Result<PathBuf> {
        let path = dir.join(asset.name);
        let lock = self.lock_for(&path.to_string_lossy()).await;
        let _guard = lock.lock().await;

        if let Ok(cached) = tokio::fs::read(&path).await {
            if sha256_hex(&cached) == asset.sha256 {
                return Ok(path);
            }
            tracing::warn!(path = %path.display(), "cached {what} is damaged; downloading it again");
        }

        tracing::info!(%url, "downloading {what}");
        let bytes = fetch(url, max_size)
            .await
            .with_context(|| format!("downloading {url}"))?;
        let digest = sha256_hex(&bytes);
        if digest != asset.sha256 {
            bail!(
                "{url} has SHA-256 {digest}, expected {}; not using it",
                asset.sha256
            );
        }

        tokio::fs::create_dir_all(dir).await?;
        let partial = path.with_extension("partial");
        let mut file = tokio::fs::File::create(&partial).await?;
        file.write_all(&bytes).await?;
        file.sync_all().await?;
        tokio::fs::rename(&partial, &path).await?;
        Ok(path)
    }
}

/// GET `url` into memory, up to `max_size` bytes. Gives up on a stalled
/// connection rather than waiting forever.
async fn fetch(url: &str, max_size: usize) -> Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(60))
        .build()?;
    let resp = client.get(url).send().await?.error_for_status()?;
    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        body.extend_from_slice(&chunk?);
        if body.len() > max_size {
            bail!("larger than {} MiB", max_size >> 20);
        }
    }
    Ok(body)
}
