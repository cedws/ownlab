//! Filesystem object storage.
//!
//! ```text
//! <root>/<project>/<bucket>/objects/<sha256(key)>.<uuid>.data
//! <root>/<project>/<bucket>/objects/<sha256(key)>.json   (ObjectMeta)
//! <root>/<project>/<bucket>/uploads/<upload-id>/{meta.json, part-N}
//! <root>/.staging/<uuid>                                (bodies being received)
//! <root>/.trash/<project>/<id>/...                      (deleted buckets)
//! ```
//!
//! Every file operation goes through a [`cap_std::fs::Dir`] handle on the
//! root, so no path, whatever the project, bucket, or upload ID in it, can
//! resolve outside the root: `..`, absolute paths, and symlinks that point
//! out are errors (on Linux this is the kernel's `openat2` with
//! `RESOLVE_BENEATH`). Bucket and object names come from S3 clients, so
//! this is enforced structurally rather than by validating every caller.
//!
//! Keys are hashed so any key (slashes, long names, `a` next to `a/b`) maps
//! to a valid file. Data files are immutable: a write puts the body in a
//! fresh data file, then atomically replaces the metadata file (via
//! [`cap_tempfile::TempFile::replace`]), which names the data file. Readers
//! therefore always see matching metadata and data, and a reader that has
//! opened a data file keeps reading it even if the object is overwritten
//! meanwhile. Listing reads the metadata files, which is fine for the
//! bucket sizes ownlab targets.
//!
//! `cap-std` is synchronous; the async methods run it on tokio's blocking
//! pool, as `tokio::fs` does internally.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

/// Directory under the root for bodies being received.
const STAGING: &str = ".staging";
/// Directory under the root for deleted buckets, kept until purged.
/// (Project names can't start with `.`, so neither clashes with one.)
const TRASH: &str = ".trash";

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

impl ObjectMeta {
    fn data_name(&self) -> String {
        self.data
            .clone()
            .unwrap_or_else(|| format!("{}.data", key_hash(&self.key)))
    }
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
    root: Arc<Dir>,
    /// Serializes metadata swaps so that every replaced data file is
    /// removed exactly once. Only held on the blocking pool.
    commit_lock: Arc<Mutex<()>>,
}

/// A body being received, in the staging directory. Pass it to
/// [`Store::commit`] or [`Store::put_part`]. Dropping it removes the file,
/// so a request that fails or is cancelled (the client disconnected, which
/// drops the handler mid-upload) leaves nothing behind; once the file has
/// been moved into place there is nothing left to remove.
#[derive(Debug)]
pub struct Staged {
    name: String,
    root: Arc<Dir>,
}

impl Staged {
    fn path(&self) -> PathBuf {
        Path::new(STAGING).join(&self.name)
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = self.root.remove_file(self.path());
    }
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

fn bucket_path(project: &str, bucket: &str) -> PathBuf {
    Path::new(project).join(bucket)
}

fn trash_path(project: &str, id: &str) -> PathBuf {
    Path::new(TRASH).join(project).join(id)
}

fn objects_path(project: &str, bucket: &str) -> PathBuf {
    bucket_path(project, bucket).join("objects")
}

fn uploads_path(project: &str, bucket: &str) -> PathBuf {
    bucket_path(project, bucket).join("uploads")
}

fn meta_name(key: &str) -> String {
    format!("{}.json", key_hash(key))
}

/// Upload IDs are UUIDs we generated; refuse anything else.
fn upload_path(project: &str, bucket: &str, upload_id: &str) -> Option<PathBuf> {
    uuid::Uuid::parse_str(upload_id).ok()?;
    Some(uploads_path(project, bucket).join(upload_id))
}

fn is_not_found(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound
}

/// Treat "not found" as success.
fn ignore_missing(r: std::io::Result<()>) -> std::io::Result<()> {
    match r {
        Err(e) if !is_not_found(&e) => Err(e),
        _ => Ok(()),
    }
}

fn read_meta(objects: &Dir, key: &str) -> Option<ObjectMeta> {
    serde_json::from_slice(&objects.read(meta_name(key)).ok()?).ok()
}

/// Create a new, empty staging file.
fn stage_sync(root: &Arc<Dir>) -> Result<(Staged, cap_std::fs::File)> {
    root.create_dir_all(STAGING)?;
    let staged = Staged {
        name: uuid::Uuid::new_v4().to_string(),
        root: Arc::clone(root),
    };
    let file = root
        .open_with(
            staged.path(),
            OpenOptions::new().write(true).create_new(true),
        )
        .context("creating a staging file")?;
    Ok((staged, file))
}

impl Store {
    /// Open (creating if needed) the store at `root`. Leftover staging
    /// files from an earlier run are removed.
    pub fn open(root: &Path) -> Result<Self> {
        std::fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
        let dir = Dir::open_ambient_dir(root, ambient_authority())
            .with_context(|| format!("opening {}", root.display()))?;
        ignore_missing(dir.remove_dir_all(STAGING)).context("clearing staging files")?;
        // Earlier versions staged bodies here.
        ignore_missing(dir.remove_dir_all(".tmp")).context("clearing staging files")?;
        Ok(Self {
            root: Arc::new(dir),
            commit_lock: Arc::default(),
        })
    }

    /// Run `f` on the root directory on the blocking pool.
    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Arc<Dir>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let root = Arc::clone(&self.root);
        tokio::task::spawn_blocking(move || f(&root))
            .await
            .context("storage task failed")?
    }

    pub async fn create_bucket(&self, project: &str, bucket: &str) -> Result<()> {
        let (objects, uploads) = (objects_path(project, bucket), uploads_path(project, bucket));
        self.run(move |root| {
            root.create_dir_all(objects)?;
            root.create_dir_all(uploads)?;
            Ok(())
        })
        .await
    }

    /// Move a bucket and its objects to the trash, as `id`.
    pub async fn trash_bucket(&self, project: &str, bucket: &str, id: &str) -> Result<()> {
        let (from, to) = (bucket_path(project, bucket), trash_path(project, id));
        self.run(move |root| {
            if let Some(parent) = to.parent() {
                root.create_dir_all(parent)?;
            }
            match root.rename(&from, root, &to) {
                Err(e) if is_not_found(&e) && !root.exists(&from) => Ok(()),
                r => Ok(r?),
            }
        })
        .await
    }

    /// Move a trashed bucket back, as `bucket`. Refuses to overwrite a
    /// bucket that is already there.
    pub async fn restore_bucket(&self, project: &str, id: &str, bucket: &str) -> Result<()> {
        let (from, to) = (trash_path(project, id), bucket_path(project, bucket));
        self.run(move |root| {
            anyhow::ensure!(!root.exists(&to), "bucket data already exists");
            root.create_dir_all(Path::new(&to).parent().unwrap_or(Path::new("")))?;
            match root.rename(&from, root, &to) {
                // Nothing was kept (e.g. it was created and deleted while
                // the daemon was down): restore it empty.
                Err(e) if is_not_found(&e) && !root.exists(&from) => {
                    root.create_dir_all(to.join("objects"))?;
                    root.create_dir_all(to.join("uploads"))?;
                    Ok(())
                }
                r => Ok(r?),
            }
        })
        .await
    }

    /// Delete a trashed bucket's objects for good.
    pub async fn purge_bucket(&self, project: &str, id: &str) -> Result<()> {
        let path = trash_path(project, id);
        self.run(move |root| Ok(ignore_missing(root.remove_dir_all(path))?))
            .await
    }

    /// Whether a bucket's data is where a live bucket's data is.
    pub async fn bucket_exists(&self, project: &str, bucket: &str) -> bool {
        let path = bucket_path(project, bucket);
        self.run(move |root| Ok(root.exists(path)))
            .await
            .unwrap_or(false)
    }

    /// Whether a trashed bucket's data is in the trash.
    pub async fn trashed_exists(&self, project: &str, id: &str) -> bool {
        let path = trash_path(project, id);
        self.run(move |root| Ok(root.exists(path)))
            .await
            .unwrap_or(false)
    }

    /// A new staging file for a body, opened for writing.
    pub async fn stage(&self) -> Result<(Staged, tokio::fs::File)> {
        let (staged, file) = self.run(stage_sync).await?;
        Ok((staged, tokio::fs::File::from_std(file.into_std())))
    }

    /// Remove a staging file that won't be committed.
    pub async fn discard(&self, staged: Staged) {
        let _ = self
            .run(move |root| Ok(root.remove_file(staged.path())?))
            .await;
    }

    pub async fn head(&self, project: &str, bucket: &str, key: &str) -> Option<ObjectMeta> {
        let (objects, key) = (objects_path(project, bucket), key.to_owned());
        self.run(move |root| Ok(read_meta(&root.open_dir(objects)?, &key)))
            .await
            .ok()
            .flatten()
    }

    /// Open an object's data together with the metadata describing it.
    pub async fn open_object(
        &self,
        project: &str,
        bucket: &str,
        key: &str,
    ) -> Option<(ObjectMeta, tokio::fs::File)> {
        let (objects, key) = (objects_path(project, bucket), key.to_owned());
        let found = self
            .run(move |root| {
                let objects = root.open_dir(objects)?;
                // An overwrite can remove the data file between reading the
                // metadata and opening it; the new metadata is in place by then.
                for _ in 0..3 {
                    let Some(meta) = read_meta(&objects, &key) else {
                        return Ok(None);
                    };
                    if let Ok(f) = objects.open(meta.data_name()) {
                        return Ok(Some((meta, f)));
                    }
                }
                Ok(None)
            })
            .await
            .ok()
            .flatten()?;
        let (meta, file) = found;
        Some((meta, tokio::fs::File::from_std(file.into_std())))
    }

    /// Copy the data of the object described by `meta` into a new staging
    /// file (for `CopyObject`).
    pub async fn stage_copy(
        &self,
        project: &str,
        bucket: &str,
        meta: &ObjectMeta,
    ) -> Result<Staged> {
        let (objects, data) = (objects_path(project, bucket), meta.data_name());
        self.run(move |root| {
            let mut src = root.open_dir(objects)?.open(data)?;
            let (staged, mut dst) = stage_sync(root)?;
            let copied = std::io::copy(&mut src, &mut dst).and_then(|_| dst.sync_all());
            if let Err(e) = copied {
                let _ = root.remove_file(staged.path());
                return Err(e.into());
            }
            Ok(staged)
        })
        .await
    }

    /// Move a fully written staging file into place as `meta.key`. On error
    /// the staging file is removed.
    pub async fn commit(
        &self,
        project: &str,
        bucket: &str,
        staged: Staged,
        meta: &ObjectMeta,
    ) -> Result<()> {
        let objects = objects_path(project, bucket);
        let meta = ObjectMeta {
            data: Some(format!(
                "{}.{}.data",
                key_hash(&meta.key),
                uuid::Uuid::new_v4()
            )),
            ..meta.clone()
        };
        let lock = Arc::clone(&self.commit_lock);
        self.run(move |root| {
            let placed = root
                .create_dir_all(&objects)
                .and_then(|()| root.open_dir(&objects))
                .and_then(|dir| {
                    root.rename(staged.path(), &dir, meta.data_name())?;
                    Ok(dir)
                });
            let dir = match placed {
                Ok(dir) => dir,
                Err(e) => {
                    let _ = root.remove_file(staged.path());
                    return Err(anyhow::Error::from(e).context("committing object"));
                }
            };
            let swapped = (|| -> Result<()> {
                let mut tmp = cap_tempfile::TempFile::new(&dir)?;
                tmp.write_all(&serde_json::to_vec(&meta)?)?;
                let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                let previous = read_meta(&dir, &meta.key);
                tmp.replace(meta_name(&meta.key))?;
                if let Some(previous) = previous {
                    ignore_missing(dir.remove_file(previous.data_name()))?;
                }
                Ok(())
            })();
            if swapped.is_err() {
                let _ = dir.remove_file(meta.data_name());
            }
            swapped
        })
        .await
    }

    pub async fn delete(&self, project: &str, bucket: &str, key: &str) -> Result<()> {
        let (objects, key) = (objects_path(project, bucket), key.to_owned());
        let lock = Arc::clone(&self.commit_lock);
        self.run(move |root| {
            let dir = match root.open_dir(objects) {
                Ok(dir) => dir,
                Err(e) if is_not_found(&e) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(meta) = read_meta(&dir, &key) else {
                return Ok(());
            };
            ignore_missing(dir.remove_file(meta_name(&key)))?;
            ignore_missing(dir.remove_file(meta.data_name()))?;
            Ok(())
        })
        .await
    }

    /// All objects, sorted by key.
    pub async fn all(&self, project: &str, bucket: &str) -> Result<Vec<ObjectMeta>> {
        self.all_in(objects_path(project, bucket)).await
    }

    async fn all_in(&self, objects: PathBuf) -> Result<Vec<ObjectMeta>> {
        self.run(move |root| {
            let mut out = Vec::new();
            let dir = match root.open_dir(objects) {
                Ok(dir) => dir,
                Err(e) if is_not_found(&e) => return Ok(out),
                Err(e) => return Err(e.into()),
            };
            for entry in dir.entries()? {
                let entry = entry?;
                if !entry.file_name().to_string_lossy().ends_with(".json") {
                    continue;
                }
                let mut data = Vec::new();
                if entry.open()?.read_to_end(&mut data).is_ok()
                    && let Ok(meta) = serde_json::from_slice::<ObjectMeta>(&data)
                {
                    out.push(meta);
                }
            }
            out.sort_by(|a, b| a.key.cmp(&b.key));
            Ok(out)
        })
        .await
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

    /// (object count, total bytes) of a trashed bucket.
    pub async fn trash_usage(&self, project: &str, id: &str) -> (u64, u64) {
        self.all_in(trash_path(project, id).join("objects"))
            .await
            .map(|v| (v.len() as u64, v.iter().map(|m| m.size).sum()))
            .unwrap_or_default()
    }

    // ----- multipart -----

    pub async fn create_upload(
        &self,
        project: &str,
        bucket: &str,
        meta: &UploadMeta,
    ) -> Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        let dir = uploads_path(project, bucket).join(&id);
        let json = serde_json::to_vec(meta)?;
        self.run(move |root| {
            root.create_dir_all(&dir)?;
            root.write(dir.join("meta.json"), json)?;
            Ok(())
        })
        .await?;
        Ok(id)
    }

    pub async fn upload_meta(
        &self,
        project: &str,
        bucket: &str,
        upload_id: &str,
    ) -> Option<UploadMeta> {
        let dir = upload_path(project, bucket, upload_id)?;
        self.run(move |root| Ok(serde_json::from_slice(&root.read(dir.join("meta.json"))?)?))
            .await
            .ok()
    }

    /// Store a received part. On error the staging file is removed.
    pub async fn put_part(
        &self,
        project: &str,
        bucket: &str,
        upload_id: &str,
        part: u32,
        staged: Staged,
    ) -> Result<()> {
        let dir = upload_path(project, bucket, upload_id);
        self.run(move |root| {
            let Some(dir) = dir else {
                let _ = root.remove_file(staged.path());
                anyhow::bail!("bad upload id");
            };
            if let Err(e) = root.rename(staged.path(), root, dir.join(format!("part-{part}"))) {
                let _ = root.remove_file(staged.path());
                return Err(e.into());
            }
            Ok(())
        })
        .await
    }

    /// Concatenate `parts` into the final object. Returns its metadata.
    pub async fn complete_upload(
        &self,
        project: &str,
        bucket: &str,
        upload_id: &str,
        parts: &[u32],
    ) -> Result<ObjectMeta> {
        let dir = upload_path(project, bucket, upload_id).context("bad upload id")?;
        let meta = self
            .upload_meta(project, bucket, upload_id)
            .await
            .context("no such upload")?;
        let parts = parts.to_vec();
        let (staged, part_md5s, size) = self
            .run(move |root| {
                let uploads = root.open_dir(&dir)?;
                let (staged, mut out) = stage_sync(root)?;
                match concat_parts(&uploads, &parts, &mut out) {
                    Ok((md5s, size)) => Ok((staged, md5s, size)),
                    Err(e) => {
                        let _ = root.remove_file(staged.path());
                        Err(e)
                    }
                }
            })
            .await?;
        let etag = format!(
            "\"{}-{}\"",
            hex::encode(Md5::digest(&part_md5s)),
            part_md5s.len() / 16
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
        self.commit(project, bucket, staged, &object).await?;
        self.abort_upload(project, bucket, upload_id).await?;
        Ok(object)
    }

    pub async fn abort_upload(&self, project: &str, bucket: &str, upload_id: &str) -> Result<()> {
        if let Some(dir) = upload_path(project, bucket, upload_id) {
            let _ = self.run(move |root| Ok(root.remove_dir_all(dir)?)).await;
        }
        Ok(())
    }
}

/// Stream `parts` of an upload into `out`, returning the concatenated MD5
/// digests of the parts and the total size. Parts are never held in memory
/// whole.
fn concat_parts(
    uploads: &Dir,
    parts: &[u32],
    out: &mut cap_std::fs::File,
) -> Result<(Vec<u8>, u64)> {
    let mut part_md5s = Vec::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    for n in parts {
        let mut part = uploads
            .open(format!("part-{n}"))
            .with_context(|| format!("missing part {n}"))?;
        let mut md5 = Md5::new();
        loop {
            let read = part.read(&mut buf)?;
            if read == 0 {
                break;
            }
            md5.update(&buf[..read]);
            out.write_all(&buf[..read])?;
            size += read as u64;
        }
        part_md5s.extend_from_slice(&md5.finalize());
    }
    out.sync_all()?;
    Ok((part_md5s, size))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// A staging file holding `body`.
    async fn staged(store: &Store, body: &str) -> Staged {
        let (staged, mut f) = store.stage().await.unwrap();
        f.write_all(body.as_bytes()).await.unwrap();
        f.flush().await.unwrap();
        staged
    }

    fn new_store(dir: &tempfile::TempDir) -> Store {
        Store::open(dir.path()).unwrap()
    }

    async fn put(store: &Store, key: &str) {
        let body = staged(store, key).await;
        let meta = ObjectMeta {
            key: key.into(),
            size: key.len() as u64,
            etag: "\"x\"".into(),
            content_type: "text/plain".into(),
            last_modified: OffsetDateTime::now_utc(),
            user_metadata: BTreeMap::new(),
            data: None,
        };
        store.commit("p", "b", body, &meta).await.unwrap();
    }

    #[tokio::test]
    async fn listing_with_delimiter_and_pagination() {
        let dir = tempfile::tempdir().unwrap();
        let store = new_store(&dir);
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

    fn data_files(dir: &tempfile::TempDir) -> usize {
        std::fs::read_dir(dir.path().join("p/b/objects"))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".data")
            })
            .count()
    }

    #[tokio::test]
    async fn overwrite_swaps_data_and_removes_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = new_store(&dir);
        store.create_bucket("p", "b").await.unwrap();
        put(&store, "k").await;
        let (_, mut old) = store.open_object("p", "b", "k").await.unwrap();

        let body = staged(&store, "longer body").await;
        let meta = ObjectMeta {
            size: 11,
            ..store.head("p", "b", "k").await.unwrap()
        };
        store.commit("p", "b", body, &meta).await.unwrap();
        assert_eq!(data_files(&dir), 1);

        // A reader that opened the old object still reads it whole.
        let mut body = String::new();
        old.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "k");

        let (meta, mut f) = store.open_object("p", "b", "k").await.unwrap();
        let mut body = String::new();
        f.read_to_string(&mut body).await.unwrap();
        assert_eq!((meta.size, body.as_str()), (11, "longer body"));

        store.delete("p", "b", "k").await.unwrap();
        assert_eq!(data_files(&dir), 0);
        assert!(store.open_object("p", "b", "k").await.is_none());
    }

    #[tokio::test]
    async fn reads_objects_written_by_older_versions() {
        let dir = tempfile::tempdir().unwrap();
        let store = new_store(&dir);
        store.create_bucket("p", "b").await.unwrap();
        let objects = dir.path().join("p/b/objects");
        let legacy = r#"{"key":"old","size":3,"etag":"\"x\"","content_type":"text/plain","last_modified":"2025-01-01T00:00:00Z"}"#;
        tokio::fs::write(objects.join(format!("{}.json", key_hash("old"))), legacy)
            .await
            .unwrap();
        tokio::fs::write(objects.join(format!("{}.data", key_hash("old"))), "abc")
            .await
            .unwrap();
        let (meta, mut f) = store.open_object("p", "b", "old").await.unwrap();
        let mut body = String::new();
        f.read_to_string(&mut body).await.unwrap();
        assert_eq!((meta.size, body.as_str()), (3, "abc"));

        // Overwriting it removes the legacy data file.
        put(&store, "old").await;
        assert_eq!(data_files(&dir), 1);
    }

    #[tokio::test]
    async fn multipart_concatenates_parts_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = new_store(&dir);
        store.create_bucket("p", "b").await.unwrap();
        let meta = UploadMeta {
            key: "big".into(),
            content_type: "application/octet-stream".into(),
            user_metadata: BTreeMap::new(),
        };
        let id = store.create_upload("p", "b", &meta).await.unwrap();
        for (n, body) in [(2, "world"), (1, "hello ")] {
            let body = staged(&store, body).await;
            store.put_part("p", "b", &id, n, body).await.unwrap();
        }
        let object = store.complete_upload("p", "b", &id, &[1, 2]).await.unwrap();
        assert_eq!(object.size, 11);
        assert!(object.etag.ends_with("-2\""));
        let (_, mut f) = store.open_object("p", "b", "big").await.unwrap();
        let mut body = String::new();
        f.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "hello world");
        assert!(store.upload_meta("p", "b", &id).await.is_none());
        assert!(store.complete_upload("p", "b", &id, &[1]).await.is_err());
    }

    #[tokio::test]
    async fn names_cannot_reach_outside_the_root() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("buckets");
        let store = Store::open(&root).unwrap();
        let secret = outer.path().join("secret");
        std::fs::write(&secret, "do not touch").unwrap();

        // `..` and absolute paths in project or bucket names are refused,
        // not resolved: nothing is created or deleted outside the root.
        for (p, b) in [("..", "x"), ("p", "../../escape"), ("/tmp", "x")] {
            assert!(store.create_bucket(p, b).await.is_err(), "{p}/{b}");
            store.trash_bucket(p, b, "t").await.ok();
            store.restore_bucket("p", "t", b).await.ok();
            store.purge_bucket(p, "t").await.ok();
            let body = staged(&store, "x").await;
            let meta = ObjectMeta {
                key: "k".into(),
                size: 1,
                etag: "\"x\"".into(),
                content_type: "text/plain".into(),
                last_modified: OffsetDateTime::now_utc(),
                user_metadata: BTreeMap::new(),
                data: None,
            };
            assert!(store.commit(p, b, body, &meta).await.is_err(), "{p}/{b}");
        }
        assert!(!outer.path().join("escape").exists());
        assert!(!outer.path().join("x").exists());
        assert_eq!(std::fs::read_to_string(&secret).unwrap(), "do not touch");

        // A symlink planted inside the root that points out is not followed.
        std::fs::create_dir_all(root.join("p")).unwrap();
        std::os::unix::fs::symlink(outer.path(), root.join("p/link")).unwrap();
        assert!(store.create_bucket("p", "link").await.is_err());
        store.trash_bucket("p", "link", "t").await.ok();
        store.purge_bucket("p", "t").await.ok();
        assert!(secret.exists());

        // Failed commits leave no staging files behind.
        assert_eq!(std::fs::read_dir(root.join(STAGING)).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn trashed_buckets_keep_their_objects_until_purged() {
        let dir = tempfile::tempdir().unwrap();
        let store = new_store(&dir);
        store.create_bucket("p", "b").await.unwrap();
        put(&store, "kept").await;

        store.trash_bucket("p", "b", "t1").await.unwrap();
        assert!(!store.bucket_exists("p", "b").await);
        assert!(store.trashed_exists("p", "t1").await);
        assert_eq!(store.trash_usage("p", "t1").await, (1, 4));
        // Reopening (a daemon restart) keeps the trash.
        let store = new_store(&dir);

        // A new bucket of the same name starts empty, and blocks restoring
        // over it.
        store.create_bucket("p", "b").await.unwrap();
        assert_eq!(store.usage("p", "b").await, (0, 0));
        assert!(store.restore_bucket("p", "t1", "b").await.is_err());
        store.restore_bucket("p", "t1", "b2").await.unwrap();
        assert_eq!(store.usage("p", "b2").await, (1, 4));

        store.trash_bucket("p", "b2", "t2").await.unwrap();
        store.purge_bucket("p", "t2").await.unwrap();
        assert!(!store.trashed_exists("p", "t2").await);
    }

    #[test]
    fn opening_clears_leftover_staging_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".staging")).unwrap();
        std::fs::write(dir.path().join(".staging/old"), "x").unwrap();
        std::fs::create_dir_all(dir.path().join(".tmp")).unwrap();
        Store::open(dir.path()).unwrap();
        assert!(!dir.path().join(".staging").exists());
        assert!(!dir.path().join(".tmp").exists());
    }
}
