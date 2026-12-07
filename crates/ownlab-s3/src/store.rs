//! Filesystem object storage.
//!
//! ```text
//! <root>/<project>/<bucket>/objects/<sha256(key)>.data
//! <root>/<project>/<bucket>/objects/<sha256(key)>.json   (ObjectMeta)
//! <root>/<project>/<bucket>/uploads/<upload-id>/{meta.json, part-N}
//! ```
//!
//! Keys are hashed so any key (slashes, long names, `a` next to `a/b`) maps
//! to a valid file. Writes go to a temp file and are renamed into place, so
//! readers never see partial objects. Listing reads the metadata files,
//! which is fine for the bucket sizes ownlab targets.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectMeta {
    pub key: String,
    pub size: u64,
    /// Quoted `ETag` as returned to clients.
    pub etag: String,
    pub content_type: String,
    #[serde(with = "time::serde::rfc3339")]
    pub last_modified: OffsetDateTime,
    #[serde(default)]
    pub user_metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadMeta {
    pub key: String,
    pub content_type: String,
    #[serde(default)]
    pub user_metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

/// Result of a listing.
#[derive(Debug, Default)]
pub struct Listing {
    pub objects: Vec<ObjectMeta>,
    pub common_prefixes: Vec<String>,
    pub truncated: bool,
    pub next_marker: Option<String>,
}

fn key_hash(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn bucket_dir(&self, project: &str, bucket: &str) -> PathBuf {
        self.root.join(project).join(bucket)
    }

    fn objects_dir(&self, project: &str, bucket: &str) -> PathBuf {
        self.bucket_dir(project, bucket).join("objects")
    }

    fn uploads_dir(&self, project: &str, bucket: &str) -> PathBuf {
        self.bucket_dir(project, bucket).join("uploads")
    }

    pub async fn create_bucket(&self, project: &str, bucket: &str) -> Result<()> {
        tokio::fs::create_dir_all(self.objects_dir(project, bucket)).await?;
        tokio::fs::create_dir_all(self.uploads_dir(project, bucket)).await?;
        Ok(())
    }

    pub async fn delete_bucket(&self, project: &str, bucket: &str) -> Result<()> {
        match tokio::fs::remove_dir_all(self.bucket_dir(project, bucket)).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Temp directory for incoming bodies (same filesystem as objects).
    pub async fn tmp_dir(&self) -> Result<PathBuf> {
        let dir = self.root.join(".tmp");
        tokio::fs::create_dir_all(&dir).await?;
        Ok(dir)
    }

    fn data_path(&self, project: &str, bucket: &str, key: &str) -> PathBuf {
        self.objects_dir(project, bucket)
            .join(format!("{}.data", key_hash(key)))
    }

    fn meta_path(&self, project: &str, bucket: &str, key: &str) -> PathBuf {
        self.objects_dir(project, bucket)
            .join(format!("{}.json", key_hash(key)))
    }

    pub async fn head(&self, project: &str, bucket: &str, key: &str) -> Option<ObjectMeta> {
        let data = tokio::fs::read(self.meta_path(project, bucket, key))
            .await
            .ok()?;
        serde_json::from_slice(&data).ok()
    }

    pub fn data_file(&self, project: &str, bucket: &str, key: &str) -> PathBuf {
        self.data_path(project, bucket, key)
    }

    /// Move a fully written temp file into place as `key`.
    pub async fn commit(
        &self,
        project: &str,
        bucket: &str,
        tmp: &Path,
        meta: &ObjectMeta,
    ) -> Result<()> {
        let dir = self.objects_dir(project, bucket);
        tokio::fs::create_dir_all(&dir).await?;
        let data = self.data_path(project, bucket, &meta.key);
        let meta_path = self.meta_path(project, bucket, &meta.key);
        let meta_tmp = meta_path.with_extension("json.tmp");
        tokio::fs::write(&meta_tmp, serde_json::to_vec(meta)?).await?;
        tokio::fs::rename(tmp, &data)
            .await
            .context("committing object")?;
        tokio::fs::rename(&meta_tmp, &meta_path).await?;
        Ok(())
    }

    pub async fn delete(&self, project: &str, bucket: &str, key: &str) -> Result<()> {
        for p in [
            self.meta_path(project, bucket, key),
            self.data_path(project, bucket, key),
        ] {
            match tokio::fs::remove_file(&p).await {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        Ok(())
    }

    /// All objects, sorted by key.
    pub async fn all(&self, project: &str, bucket: &str) -> Result<Vec<ObjectMeta>> {
        let mut out = Vec::new();
        let mut rd = match tokio::fs::read_dir(self.objects_dir(project, bucket)).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        while let Some(entry) = rd.next_entry().await? {
            let name = entry.file_name();
            if !name.to_string_lossy().ends_with(".json") {
                continue;
            }
            if let Ok(data) = tokio::fs::read(entry.path()).await
                && let Ok(meta) = serde_json::from_slice::<ObjectMeta>(&data)
            {
                out.push(meta);
            }
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    /// S3 listing semantics: prefix, delimiter roll-up, marker, max keys.
    pub async fn list(
        &self,
        project: &str,
        bucket: &str,
        prefix: &str,
        delimiter: Option<&str>,
        after: Option<&str>,
        max_keys: usize,
    ) -> Result<Listing> {
        let mut listing = Listing::default();
        let mut seen_prefixes = std::collections::BTreeSet::new();
        let mut count = 0;
        for meta in self.all(project, bucket).await? {
            if !meta.key.starts_with(prefix) || after.is_some_and(|a| meta.key.as_str() <= a) {
                continue;
            }
            let rolled_up = delimiter.filter(|d| !d.is_empty()).and_then(|d| {
                meta.key[prefix.len()..]
                    .find(d)
                    .map(|i| meta.key[..prefix.len() + i + d.len()].to_owned())
            });
            if let Some(cp) = &rolled_up
                && seen_prefixes.contains(cp)
            {
                continue;
            }
            if count == max_keys {
                listing.truncated = true;
                break;
            }
            count += 1;
            listing.next_marker = Some(rolled_up.clone().unwrap_or_else(|| meta.key.clone()));
            match rolled_up {
                Some(cp) => {
                    seen_prefixes.insert(cp.clone());
                    listing.common_prefixes.push(cp);
                }
                None => listing.objects.push(meta),
            }
        }
        if !listing.truncated {
            listing.next_marker = None;
        }
        Ok(listing)
    }

    /// (object count, total bytes).
    pub async fn usage(&self, project: &str, bucket: &str) -> (u64, u64) {
        self.all(project, bucket)
            .await
            .map(|v| (v.len() as u64, v.iter().map(|m| m.size).sum()))
            .unwrap_or_default()
    }

    // ----- multipart -----

    fn upload_dir(&self, project: &str, bucket: &str, upload_id: &str) -> Option<PathBuf> {
        // Upload IDs are UUIDs we generated; refuse anything else.
        uuid::Uuid::parse_str(upload_id).ok()?;
        Some(self.uploads_dir(project, bucket).join(upload_id))
    }

    pub async fn create_upload(
        &self,
        project: &str,
        bucket: &str,
        meta: &UploadMeta,
    ) -> Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        let dir = self.uploads_dir(project, bucket).join(&id);
        tokio::fs::create_dir_all(&dir).await?;
        tokio::fs::write(dir.join("meta.json"), serde_json::to_vec(meta)?).await?;
        Ok(id)
    }

    pub async fn upload_meta(
        &self,
        project: &str,
        bucket: &str,
        upload_id: &str,
    ) -> Option<UploadMeta> {
        let dir = self.upload_dir(project, bucket, upload_id)?;
        serde_json::from_slice(&tokio::fs::read(dir.join("meta.json")).await.ok()?).ok()
    }

    pub async fn put_part(
        &self,
        project: &str,
        bucket: &str,
        upload_id: &str,
        part: u32,
        tmp: &Path,
    ) -> Result<()> {
        let dir = self
            .upload_dir(project, bucket, upload_id)
            .context("bad upload id")?;
        tokio::fs::rename(tmp, dir.join(format!("part-{part}"))).await?;
        Ok(())
    }

    /// Concatenate `parts` into the final object. Returns its metadata.
    pub async fn complete_upload(
        &self,
        project: &str,
        bucket: &str,
        upload_id: &str,
        parts: &[u32],
    ) -> Result<ObjectMeta> {
        let dir = self
            .upload_dir(project, bucket, upload_id)
            .context("bad upload id")?;
        let meta = self
            .upload_meta(project, bucket, upload_id)
            .await
            .context("no such upload")?;
        let tmp = self.tmp_dir().await?.join(uuid::Uuid::new_v4().to_string());
        let mut out = tokio::fs::File::create(&tmp).await?;
        let mut part_md5s = Vec::new();
        let mut size = 0u64;
        for n in parts {
            let data = tokio::fs::read(dir.join(format!("part-{n}")))
                .await
                .with_context(|| format!("missing part {n}"))?;
            part_md5s.extend_from_slice(&Md5::digest(&data));
            size += data.len() as u64;
            out.write_all(&data).await?;
        }
        out.sync_all().await?;
        drop(out);
        let etag = format!(
            "\"{}-{}\"",
            hex::encode(Md5::digest(&part_md5s)),
            parts.len()
        );
        let object = ObjectMeta {
            key: meta.key,
            size,
            etag,
            content_type: meta.content_type,
            last_modified: OffsetDateTime::now_utc(),
            user_metadata: meta.user_metadata,
        };
        self.commit(project, bucket, &tmp, &object).await?;
        let _ = tokio::fs::remove_dir_all(&dir).await;
        Ok(object)
    }

    pub async fn abort_upload(&self, project: &str, bucket: &str, upload_id: &str) -> Result<()> {
        if let Some(dir) = self.upload_dir(project, bucket, upload_id) {
            let _ = tokio::fs::remove_dir_all(dir).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn put(store: &Store, key: &str) {
        let tmp = store.tmp_dir().await.unwrap().join(key_hash(key));
        tokio::fs::write(&tmp, key).await.unwrap();
        let meta = ObjectMeta {
            key: key.into(),
            size: key.len() as u64,
            etag: "\"x\"".into(),
            content_type: "text/plain".into(),
            last_modified: OffsetDateTime::now_utc(),
            user_metadata: BTreeMap::new(),
        };
        store.commit("p", "b", &tmp, &meta).await.unwrap();
    }

    #[tokio::test]
    async fn listing_with_delimiter_and_pagination() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        store.create_bucket("p", "b").await.unwrap();
        for k in ["a/1", "a/2", "b/1", "c", "d"] {
            put(&store, k).await;
        }
        let l = store
            .list("p", "b", "", Some("/"), None, 1000)
            .await
            .unwrap();
        assert_eq!(l.common_prefixes, ["a/", "b/"]);
        assert_eq!(
            l.objects.iter().map(|o| o.key.as_str()).collect::<Vec<_>>(),
            ["c", "d"]
        );

        let page = store.list("p", "b", "", None, None, 2).await.unwrap();
        assert!(page.truncated);
        assert_eq!(page.objects.len(), 2);
        let next = store
            .list("p", "b", "", None, page.next_marker.as_deref(), 10)
            .await
            .unwrap();
        assert_eq!(next.objects.first().unwrap().key, "b/1");

        let a = store
            .list("p", "b", "a/", Some("/"), None, 1000)
            .await
            .unwrap();
        assert_eq!(a.objects.len(), 2);

        store.delete("p", "b", "c").await.unwrap();
        assert!(store.head("p", "b", "c").await.is_none());
        assert_eq!(store.usage("p", "b").await.0, 4);
    }
}
