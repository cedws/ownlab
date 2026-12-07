//! Filesystem object storage.
//!
//! ```text
//! <root>/<project>/<bucket>/objects/<sha256(key)>.<uuid>.data
//! <root>/<project>/<bucket>/objects/<sha256(key)>.json   (ObjectMeta)
//! <root>/<project>/<bucket>/uploads/<upload-id>/{meta.json, part-N}
//! ```
//!
//! Keys are hashed so any key (slashes, long names, `a` next to `a/b`) maps
//! to a valid file. Data files are immutable: a write puts the body in a
//! fresh data file, then atomically replaces the metadata file, which names
//! the data file. Readers therefore always see matching metadata and data,
//! and a reader that has opened a data file keeps reading it even if the
//! object is overwritten meanwhile. Listing reads the metadata files, which
//! is fine for the bucket sizes ownlab targets.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use std::sync::Arc;

use anyhow::{Context, Result};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    /// File name of the object's data in the bucket's `objects` directory.
    /// Set by [`Store::commit`]; `None` in metadata written by older
    /// versions, whose data lives at `<sha256(key)>.data`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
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
    /// Serializes metadata swaps so that every replaced data file is
    /// removed exactly once.
    commit_lock: Arc<tokio::sync::Mutex<()>>,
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
        Self {
            root: root.into(),
            commit_lock: Arc::default(),
        }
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

    /// The data file of the object described by `meta`.
    pub fn data_path(&self, project: &str, bucket: &str, meta: &ObjectMeta) -> PathBuf {
        let name = meta
            .data
            .clone()
            .unwrap_or_else(|| format!("{}.data", key_hash(&meta.key)));
        self.objects_dir(project, bucket).join(name)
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

    /// Open an object's data together with the metadata describing it.
    pub async fn open(
        &self,
        project: &str,
        bucket: &str,
        key: &str,
    ) -> Option<(ObjectMeta, tokio::fs::File)> {
        // An overwrite can remove the data file between reading the
        // metadata and opening it; the new metadata is in place by then.
        for _ in 0..3 {
            let meta = self.head(project, bucket, key).await?;
            if let Ok(f) = tokio::fs::File::open(self.data_path(project, bucket, &meta)).await {
                return Some((meta, f));
            }
        }
        None
    }

    /// Move a fully written temp file into place as `meta.key`. On error the
    /// temp file is removed.
    pub async fn commit(
        &self,
        project: &str,
        bucket: &str,
        tmp: &Path,
        meta: &ObjectMeta,
    ) -> Result<()> {
        let result = self.commit_inner(project, bucket, tmp, meta).await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(tmp).await;
        }
        result
    }

    async fn commit_inner(
        &self,
        project: &str,
        bucket: &str,
        tmp: &Path,
        meta: &ObjectMeta,
    ) -> Result<()> {
        let dir = self.objects_dir(project, bucket);
        tokio::fs::create_dir_all(&dir).await?;
        let meta = ObjectMeta {
            data: Some(format!(
                "{}.{}.data",
                key_hash(&meta.key),
                uuid::Uuid::new_v4()
            )),
            ..meta.clone()
        };
        let data = self.data_path(project, bucket, &meta);
        tokio::fs::rename(tmp, &data)
            .await
            .context("committing object")?;
        let meta_path = self.meta_path(project, bucket, &meta.key);
        let meta_tmp = dir.join(format!("{}.json.tmp", uuid::Uuid::new_v4()));
        let swapped = async {
            tokio::fs::write(&meta_tmp, serde_json::to_vec(&meta)?).await?;
            let _guard = self.commit_lock.lock().await;
            let previous = self.head(project, bucket, &meta.key).await;
            tokio::fs::rename(&meta_tmp, &meta_path).await?;
            if let Some(previous) = previous {
                remove_if_exists(&self.data_path(project, bucket, &previous)).await?;
            }
            anyhow::Ok(())
        }
        .await;
        if swapped.is_err() {
            let _ = tokio::fs::remove_file(&meta_tmp).await;
            let _ = tokio::fs::remove_file(&data).await;
        }
        swapped
    }

    pub async fn delete(&self, project: &str, bucket: &str, key: &str) -> Result<()> {
        let _guard = self.commit_lock.lock().await;
        let Some(meta) = self.head(project, bucket, key).await else {
            return Ok(());
        };
        remove_if_exists(&self.meta_path(project, bucket, key)).await?;
        remove_if_exists(&self.data_path(project, bucket, &meta)).await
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
            if !meta.key.starts_with(prefix) {
                continue;
            }
            let rolled_up = delimiter.filter(|d| !d.is_empty()).and_then(|d| {
                meta.key[prefix.len()..]
                    .find(d)
                    .map(|i| meta.key[..prefix.len() + i + d.len()].to_owned())
            });
            // A key's place in the listing is its common prefix if it rolls
            // up into one. Comparing that (not the key) against the marker
            // keeps a page ending in `a/` from repeating `a/` on the next
            // page because of the keys inside it.
            let position = rolled_up.as_deref().unwrap_or(&meta.key);
            if after.is_some_and(|a| position <= a) {
                continue;
            }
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
        let (part_md5s, size) = match concat_parts(&dir, parts, &tmp).await {
            Ok(v) => v,
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(e);
            }
        };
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
            data: None,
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

async fn remove_if_exists(path: &Path) -> Result<()> {
    match tokio::fs::remove_file(path).await {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Stream `parts` of an upload into `out`, returning the concatenated MD5
/// digests of the parts and the total size. Parts are never held in memory
/// whole.
async fn concat_parts(dir: &Path, parts: &[u32], out: &Path) -> Result<(Vec<u8>, u64)> {
    let mut file = tokio::fs::File::create(out).await?;
    let mut part_md5s = Vec::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    for n in parts {
        let mut part = tokio::fs::File::open(dir.join(format!("part-{n}")))
            .await
            .with_context(|| format!("missing part {n}"))?;
        let mut md5 = Md5::new();
        loop {
            let read = part.read(&mut buf).await?;
            if read == 0 {
                break;
            }
            md5.update(&buf[..read]);
            file.write_all(&buf[..read]).await?;
            size += read as u64;
        }
        part_md5s.extend_from_slice(&md5.finalize());
    }
    file.sync_all().await?;
    Ok((part_md5s, size))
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
            data: None,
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

        // Paging one entry at a time with a delimiter visits each common
        // prefix exactly once.
        let mut seen = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let page = store
                .list("p", "b", "", Some("/"), marker.as_deref(), 1)
                .await
                .unwrap();
            seen.extend(page.common_prefixes.iter().cloned());
            seen.extend(page.objects.iter().map(|o| o.key.clone()));
            if !page.truncated {
                break;
            }
            assert!(seen.len() < 10, "pagination does not terminate: {seen:?}");
            marker = page.next_marker;
        }
        assert_eq!(seen, ["a/", "b/", "c", "d"]);

        store.delete("p", "b", "c").await.unwrap();
        assert!(store.head("p", "b", "c").await.is_none());
        assert_eq!(store.usage("p", "b").await.0, 4);
    }

    async fn data_files(store: &Store) -> usize {
        let mut n = 0;
        let mut rd = tokio::fs::read_dir(store.objects_dir("p", "b"))
            .await
            .unwrap();
        while let Some(e) = rd.next_entry().await.unwrap() {
            n += usize::from(e.file_name().to_string_lossy().ends_with(".data"));
        }
        n
    }

    #[tokio::test]
    async fn overwrite_swaps_data_and_removes_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        store.create_bucket("p", "b").await.unwrap();
        put(&store, "k").await;
        let (_, mut old) = store.open("p", "b", "k").await.unwrap();

        let tmp = store.tmp_dir().await.unwrap().join("new");
        tokio::fs::write(&tmp, "longer body").await.unwrap();
        let meta = ObjectMeta {
            size: 11,
            ..store.head("p", "b", "k").await.unwrap()
        };
        store.commit("p", "b", &tmp, &meta).await.unwrap();
        assert_eq!(data_files(&store).await, 1);

        // A reader that opened the old object still reads it whole.
        let mut body = String::new();
        old.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "k");

        let (meta, mut f) = store.open("p", "b", "k").await.unwrap();
        let mut body = String::new();
        f.read_to_string(&mut body).await.unwrap();
        assert_eq!((meta.size, body.as_str()), (11, "longer body"));

        store.delete("p", "b", "k").await.unwrap();
        assert_eq!(data_files(&store).await, 0);
        assert!(store.open("p", "b", "k").await.is_none());
    }

    #[tokio::test]
    async fn reads_objects_written_by_older_versions() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        store.create_bucket("p", "b").await.unwrap();
        let objects = store.objects_dir("p", "b");
        let legacy = r#"{"key":"old","size":3,"etag":"\"x\"","content_type":"text/plain","last_modified":"2025-01-01T00:00:00Z"}"#;
        tokio::fs::write(objects.join(format!("{}.json", key_hash("old"))), legacy)
            .await
            .unwrap();
        tokio::fs::write(objects.join(format!("{}.data", key_hash("old"))), "abc")
            .await
            .unwrap();
        let (meta, mut f) = store.open("p", "b", "old").await.unwrap();
        let mut body = String::new();
        f.read_to_string(&mut body).await.unwrap();
        assert_eq!((meta.size, body.as_str()), (3, "abc"));

        // Overwriting it removes the legacy data file.
        put(&store, "old").await;
        assert_eq!(data_files(&store).await, 1);
    }

    #[tokio::test]
    async fn multipart_concatenates_parts_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        store.create_bucket("p", "b").await.unwrap();
        let meta = UploadMeta {
            key: "big".into(),
            content_type: "application/octet-stream".into(),
            user_metadata: BTreeMap::new(),
        };
        let id = store.create_upload("p", "b", &meta).await.unwrap();
        for (n, body) in [(2, "world"), (1, "hello ")] {
            let tmp = store.tmp_dir().await.unwrap().join(format!("part{n}"));
            tokio::fs::write(&tmp, body).await.unwrap();
            store.put_part("p", "b", &id, n, &tmp).await.unwrap();
        }
        let object = store.complete_upload("p", "b", &id, &[1, 2]).await.unwrap();
        assert_eq!(object.size, 11);
        assert!(object.etag.ends_with("-2\""));
        let (_, mut f) = store.open("p", "b", "big").await.unwrap();
        let mut body = String::new();
        f.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "hello world");
        assert!(store.upload_meta("p", "b", &id).await.is_none());
        assert!(store.complete_upload("p", "b", &id, &[1]).await.is_err());
    }
}
