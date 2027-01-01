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
    /// `asset`, cached as `dir/<name>`: checked against its SHA-256 the
    /// first time (the cached copy may be damaged), and downloaded from
    /// `url` (into memory, up to `max_size` bytes) when it's missing or
    /// wrong.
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
        let _guard = self.lock(&path.to_string_lossy()).await;
        let verified = |path: &PathBuf| {
            let mut verified = self.verified.lock().expect("verified lock");
            verified.insert(path.clone());
        };

        if self.verified.lock().expect("verified lock").contains(&path) && path.exists() {
            return Ok(path);
        }
        if let Ok(cached) = tokio::fs::read(&path).await {
            let digest = tokio::task::spawn_blocking(move || sha256_hex(&cached)).await?;
            if digest == asset.sha256 {
                verified(&path);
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
        verified(&path);
        Ok(path)
    }
}

/// GET `url`, giving up on a stalled connection rather than waiting
/// forever.
pub(crate) async fn get(url: &str) -> Result<reqwest::Response> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(60))
        .build()?;
    Ok(client.get(url).send().await?.error_for_status()?)
}

/// GET `url` into memory, up to `max_size` bytes.
async fn fetch(url: &str, max_size: usize) -> Result<Vec<u8>> {
    let resp = get(url).await?;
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

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt as _;

    use super::*;

    /// The model is `proofs/Ownlab/Client.lean`.
    #[tokio::test]
    async fn downloads_are_used_as_the_model_says() {
        // SHA-256 of `right`.
        const SHA256: &str = "27042f4e6eca7d0b2a7ee4026df2ecfa51d3339e6d122aa099118ecd8563bad9";
        let store = |dir: &Path| {
            let tools = crate::Tools {
                mkfs_erofs: "mkfs.erofs".into(),
                qemu_img: "qemu-img".into(),
            };
            ImageStore::new(dir, tools)
        };
        let asset = Asset {
            name: "file",
            sha256: SHA256,
        };
        for line in include_str!("../testdata/downloads.txt").lines().skip(2) {
            let w: Vec<&str> = line.split(' ').collect();
            let tmp = tempfile::tempdir().unwrap();
            let file = tmp.path().join("file");
            if w[0] != "-" {
                std::fs::write(&file, w[0]).unwrap();
            }
            let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/file", server.local_addr().unwrap());
            let body = w[1].to_owned();
            let served = tokio::spawn(async move {
                let (mut s, _) = server.accept().await.unwrap();
                let _ = s.read(&mut [0; 4096]).await;
                let answer = match body.as_str() {
                    "-" => "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_owned(),
                    b => format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{b}", b.len()),
                };
                let _ = s.write_all(answer.as_bytes()).await;
            });
            let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_else(|_| "-".into());
            let got = store(tmp.path());
            let got = got.pinned("a file", tmp.path(), &asset, &url, 100).await;
            assert_eq!(
                got.map_or_else(|_| "-".into(), |p| read(&p)),
                w[2],
                "{line}"
            );
            assert_eq!(read(&file), w[3], "{line}");
            served.abort();
        }
    }
}
