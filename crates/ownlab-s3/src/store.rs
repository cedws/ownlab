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
//! fresh data file, then atomically replaces the metadata file, which names
//! the data file, all synced to disk before the write is acknowledged. A
//! reader that has
//! opened a data file keeps reading it even if the object is overwritten
//! meanwhile.
//!
//! The metadata files are the truth on disk; each bucket's are read once,
//! into an index in memory that answers lookups and listings. The lock on
//! the indexes also serializes changes, so readers always see matching
//! metadata and data.
//!
//! `cap-std` is synchronous; the async methods run it on tokio's blocking
//! pool, as `tokio::fs` does internally.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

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

/// A bucket's objects by key.
type Index = BTreeMap<String, ObjectMeta>;

/// The indexes of the buckets used so far, by `objects` directory.
type Indexes = HashMap<PathBuf, Index>;

#[derive(Debug, Clone)]
pub struct Store {
    root: Arc<Dir>,
    path: Arc<PathBuf>,
    /// Held while objects or buckets change. Only taken on the blocking
    /// pool.
    indexes: Arc<Mutex<Indexes>>,
    /// Bytes of uploads under way, by project and bucket: on disk, but not
    /// among the objects yet.
    receiving: Arc<Mutex<HashMap<(String, String), u64>>>,
    /// The size of each trashed bucket, which doesn't change.
    trashed: Arc<Mutex<HashMap<PathBuf, u64>>>,
}

/// What must hold for a write to go ahead (`If-None-Match`, `If-Match`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Precondition {
    #[default]
    None,
    /// The key has no object yet.
    Absent,
    /// The key's object has this (quoted) `ETag`.
    Matches(String),
}

impl Precondition {
    fn holds(&self, current: Option<&ObjectMeta>) -> bool {
        match self {
            Self::None => true,
            Self::Absent => current.is_none(),
            Self::Matches(etag) => current.is_some_and(|m| m.etag == *etag),
        }
    }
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

    /// The whole body, as text.
    pub fn read_to_string(&self) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.root.read(self.path())?).into_owned())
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

/// Read a bucket's metadata files.
fn read_index(root: &Dir, objects: &Path) -> std::io::Result<Index> {
    let mut index = Index::new();
    for entry in root.open_dir(objects)?.entries()? {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().ends_with(".json") {
            continue;
        }
        let mut data = Vec::new();
        entry.open()?.read_to_end(&mut data)?;
        match serde_json::from_slice::<ObjectMeta>(&data) {
            Ok(meta) => {
                index.insert(meta.key.clone(), meta);
            }
            Err(e) => tracing::warn!(file = ?entry.file_name(), "damaged object metadata: {e}"),
        }
    }
    Ok(index)
}

/// The index of the bucket at `objects`, read on first use.
fn index<'a>(
    root: &Dir,
    indexes: &'a mut Indexes,
    objects: &Path,
) -> std::io::Result<&'a mut Index> {
    if !indexes.contains_key(objects) {
        indexes.insert(objects.to_owned(), read_index(root, objects)?);
    }
    Ok(indexes.get_mut(objects).expect("just inserted"))
}

/// Object count and total bytes.
fn totals(index: &Index) -> (u64, u64) {
    (index.len() as u64, index.values().map(|m| m.size).sum())
}

/// Have the renaming of what is at these paths on disk.
fn sync_parents(root: &Dir, paths: [&Path; 2]) -> Result<()> {
    for dir in paths.into_iter().filter_map(Path::parent) {
        root.open(dir)?.sync_all()?;
    }
    Ok(())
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
            path: Arc::new(root.to_owned()),
            indexes: Arc::default(),
            receiving: Arc::default(),
            trashed: Arc::default(),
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

    /// Like [`Self::run`], holding the lock on the indexes.
    async fn locked<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Arc<Dir>, &mut Indexes) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let indexes = Arc::clone(&self.indexes);
        self.run(move |root| {
            f(
                root,
                &mut indexes.lock().unwrap_or_else(PoisonError::into_inner),
            )
        })
        .await
    }

    /// Read from a bucket's index; one without a directory is empty.
    async fn read<T: Send + 'static>(
        &self,
        project: &str,
        bucket: &str,
        f: impl FnOnce(&Index) -> T + Send + 'static,
    ) -> Result<T> {
        let objects = objects_path(project, bucket);
        self.locked(move |root, indexes| match index(root, indexes, &objects) {
            Ok(index) => Ok(f(index)),
            Err(e) if is_not_found(&e) => Ok(f(&Index::new())),
            Err(e) => Err(e.into()),
        })
        .await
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

    /// Move a bucket and its objects to the trash, as `id`, unless that was
    /// done before: then whatever is at `bucket` is something else.
    pub async fn trash_bucket(&self, project: &str, bucket: &str, id: &str) -> Result<()> {
        let (from, to) = (bucket_path(project, bucket), trash_path(project, id));
        self.locked(move |root, indexes| {
            if root.exists(&to) {
                return Ok(());
            }
            indexes.remove(&from.join("objects"));
            if let Some(parent) = to.parent() {
                root.create_dir_all(parent)?;
            }
            match root.rename(&from, root, &to) {
                Err(e) if is_not_found(&e) && !root.exists(&from) => Ok(()),
                Err(e) => Err(e.into()),
                Ok(()) => sync_parents(root, [&from, &to]),
            }
        })
        .await
    }

    /// Move a trashed bucket back, as `bucket`. Refuses to overwrite a
    /// bucket that is already there.
    pub async fn restore_bucket(&self, project: &str, id: &str, bucket: &str) -> Result<()> {
        let (from, to) = (trash_path(project, id), bucket_path(project, bucket));
        self.locked(move |root, indexes| {
            indexes.remove(&to.join("objects"));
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
                Err(e) => Err(e.into()),
                Ok(()) => sync_parents(root, [&from, &to]),
            }
        })
        .await
    }

    /// Delete a trashed bucket's objects for good.
    pub async fn purge_bucket(&self, project: &str, id: &str) -> Result<()> {
        let path = trash_path(project, id);
        let trashed = Arc::clone(&self.trashed);
        self.run(move |root| {
            let mut trashed = trashed.lock().unwrap_or_else(PoisonError::into_inner);
            trashed.remove(&path);
            Ok(ignore_missing(root.remove_dir_all(path))?)
        })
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

    /// Fail when the filesystem is nearly full.
    pub fn check_space(&self) -> std::io::Result<()> {
        ownlab_storage::check_free_space(&self.path)
    }

    pub async fn head(&self, project: &str, bucket: &str, key: &str) -> Option<ObjectMeta> {
        let key = key.to_owned();
        self.read(project, bucket, move |index| index.get(&key).cloned())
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
        let (meta, file) = self
            .locked(move |root, indexes| {
                let meta = index(root, indexes, &objects)?
                    .get(&key)
                    .cloned()
                    .context("no such object")?;
                let file = root.open(objects.join(meta.data_name()))?;
                Ok((meta, file))
            })
            .await
            .ok()?;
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
            std::io::copy(&mut src, &mut dst)?;
            Ok(staged)
        })
        .await
    }

    /// Move a fully written staging file into place as `meta.key`, unless
    /// `precondition` doesn't hold: then nothing changes, and the result is
    /// `false`.
    pub async fn commit(
        &self,
        project: &str,
        bucket: &str,
        staged: Staged,
        meta: &ObjectMeta,
        precondition: Precondition,
    ) -> Result<bool> {
        let objects = objects_path(project, bucket);
        let meta = ObjectMeta {
            data: Some(format!(
                "{}.{}.data",
                key_hash(&meta.key),
                uuid::Uuid::new_v4()
            )),
            ..meta.clone()
        };
        let indexes = Arc::clone(&self.indexes);
        self.run(move |root| {
            // Everything slow happens before taking the lock.
            root.open(staged.path())?.sync_all()?;
            let (staged_meta, mut file) = stage_sync(root)?;
            file.write_all(&serde_json::to_vec(&meta)?)?;
            file.sync_all()?;
            {
                let mut indexes = indexes.lock().unwrap_or_else(PoisonError::into_inner);
                let index = index(root, &mut indexes, &objects).context("opening the bucket")?;
                if !precondition.holds(index.get(&meta.key)) {
                    return Ok(false);
                }
                let data = objects.join(meta.data_name());
                root.rename(staged.path(), root, &data)
                    .context("committing object")?;
                let meta_path = objects.join(meta_name(&meta.key));
                if let Err(e) = root.rename(staged_meta.path(), root, meta_path) {
                    let _ = root.remove_file(data);
                    return Err(e.into());
                }
                // The new object is in place: a file of the old one that
                // can't be removed only takes space.
                if let Some(old) = index.insert(meta.key.clone(), meta)
                    && let Err(e) = ignore_missing(root.remove_file(objects.join(old.data_name())))
                {
                    tracing::warn!("removing replaced object data: {e}");
                }
            }
            root.open(&objects)?.sync_all()?;
            Ok(true)
        })
        .await
    }

    pub async fn delete(&self, project: &str, bucket: &str, key: &str) -> Result<()> {
        let (objects, key) = (objects_path(project, bucket), key.to_owned());
        self.locked(move |root, indexes| {
            let index = match index(root, indexes, &objects) {
                Ok(index) => index,
                Err(e) if is_not_found(&e) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            if let Some(meta) = index.get(&key) {
                ignore_missing(root.remove_file(objects.join(meta_name(&key))))?;
                let data = objects.join(meta.data_name());
                index.remove(&key);
                ignore_missing(root.remove_file(data))?;
            }
            Ok(())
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
        let prefix = prefix.to_owned();
        let delimiter = delimiter.filter(|d| !d.is_empty()).map(str::to_owned);
        let after = after.map(str::to_owned);
        self.read(project, bucket, move |index| {
            list_index(
                index,
                &prefix,
                delimiter.as_deref(),
                after.as_deref(),
                max_keys,
            )
        })
        .await
    }

    /// (object count, total bytes).
    pub async fn usage(&self, project: &str, bucket: &str) -> (u64, u64) {
        self.read(project, bucket, totals).await.unwrap_or_default()
    }

    /// (object count, total bytes) of a trashed bucket.
    pub async fn trash_usage(&self, project: &str, id: &str) -> (u64, u64) {
        let objects = trash_path(project, id).join("objects");
        self.run(move |root| Ok(totals(&read_index(root, &objects)?)))
            .await
            .unwrap_or_default()
    }

    /// Bytes a bucket takes, with the parts of unfinished uploads.
    pub async fn bucket_size(&self, project: &str, bucket: &str) -> Result<u64> {
        let bucket = bucket_path(project, bucket);
        self.locked(move |root, indexes| bucket_size(root, indexes, &bucket))
            .await
    }

    /// Bytes all buckets of a project take, also those in the trash.
    pub async fn project_size(&self, project: &str) -> Result<u64> {
        let (dir, trash) = (PathBuf::from(project), Path::new(TRASH).join(project));
        let trashed = Arc::clone(&self.trashed);
        self.locked(move |root, indexes| {
            let mut size = 0;
            for bucket in names(root, &dir)? {
                size += bucket_size(root, indexes, &dir.join(bucket))?;
            }
            let mut trashed = trashed.lock().unwrap_or_else(PoisonError::into_inner);
            for id in names(root, &trash)? {
                let bucket = trash.join(id);
                size += if let Some(size) = trashed.get(&bucket) {
                    *size
                } else {
                    // Not among the indexes that are kept.
                    let size = bucket_size(root, &mut Indexes::new(), &bucket)?;
                    trashed.insert(bucket, size);
                    size
                };
            }
            Ok(size)
        })
        .await
    }

    /// Count `bytes` more as being received (or, if `done`, no longer).
    pub(crate) fn receiving(&self, project: &str, bucket: &str, bytes: u64, done: bool) {
        let mut all = self
            .receiving
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (project.to_owned(), bucket.to_owned());
        let n = all.entry(key.clone()).or_default();
        *n = if done {
            n.saturating_sub(bytes)
        } else {
            *n + bytes
        };
        if *n == 0 {
            all.remove(&key);
        }
    }

    /// Bytes being received: for the bucket, and for all of the project's.
    pub(crate) fn being_received(&self, project: &str, bucket: &str) -> (u64, u64) {
        let all = self
            .receiving
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let of_project = all.iter().filter(|((p, _), _)| p == project);
        of_project.fold((0, 0), |(own, sum), ((_, b), n)| {
            (if b == bucket { *n } else { own }, sum + n)
        })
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

    /// Remove multipart uploads nothing was added to for `max_age`: their
    /// clients gave up on them. Returns how many.
    pub async fn expire_uploads(&self, max_age: Duration) -> Result<usize> {
        self.run(move |root| {
            let mut removed = 0;
            for project in subdirs(root)?.filter(|(name, _)| !name.starts_with('.')) {
                for (_, bucket) in subdirs(&project.1)? {
                    let Ok(uploads) = bucket.open_dir("uploads") else {
                        continue;
                    };
                    for (id, upload) in subdirs(&uploads)? {
                        let idle = upload.dir_metadata()?.modified()?.into_std().elapsed();
                        if idle.is_ok_and(|idle| idle > max_age) {
                            uploads.remove_dir_all(id)?;
                            removed += 1;
                        }
                    }
                }
            }
            Ok(removed)
        })
        .await
    }

    /// Store a received part.
    pub async fn put_part(
        &self,
        project: &str,
        bucket: &str,
        upload_id: &str,
        part: u32,
        staged: Staged,
    ) -> Result<()> {
        let dir = upload_path(project, bucket, upload_id).context("bad upload id")?;
        self.run(move |root| {
            Ok(root.rename(staged.path(), root, dir.join(format!("part-{part}")))?)
        })
        .await
    }

    /// Concatenate `parts` into the final object. Each must be the one with
    /// the MD5 digest given for it, if any: another may have been uploaded in
    /// its place since. Returns the object's metadata, or `None` (keeping the
    /// upload) if `precondition` doesn't hold.
    pub async fn complete_upload(
        &self,
        project: &str,
        bucket: &str,
        upload_id: &str,
        parts: &[(u32, Option<String>)],
        precondition: Precondition,
    ) -> Result<Option<ObjectMeta>> {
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
                let (md5s, size) = concat_parts(&uploads, &parts, &mut out)?;
                Ok((staged, md5s, size))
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
        if !self
            .commit(project, bucket, staged, &object, precondition)
            .await?
        {
            return Ok(None);
        }
        self.abort_upload(project, bucket, upload_id).await?;
        Ok(Some(object))
    }

    pub async fn abort_upload(&self, project: &str, bucket: &str, upload_id: &str) -> Result<()> {
        if let Some(dir) = upload_path(project, bucket, upload_id) {
            let _ = self.run(move |root| Ok(root.remove_dir_all(dir)?)).await;
        }
        Ok(())
    }
}

/// What is in `dir`; nothing if there is none.
fn names(root: &Dir, dir: &Path) -> std::io::Result<Vec<String>> {
    match root.open_dir(dir) {
        Err(e) if is_not_found(&e) => Ok(Vec::new()),
        Err(e) => Err(e),
        Ok(dir) => Ok(subdirs(&dir)?.map(|(name, _)| name).collect()),
    }
}

/// Bytes that the objects and the unfinished uploads of the bucket at `bucket`
/// take.
fn bucket_size(root: &Dir, indexes: &mut Indexes, bucket: &Path) -> Result<u64> {
    let mut size = match index(root, indexes, &bucket.join("objects")) {
        Ok(index) => totals(index).1,
        Err(e) if is_not_found(&e) => 0,
        Err(e) => return Err(e.into()),
    };
    let uploads = bucket.join("uploads");
    for id in names(root, &uploads)? {
        // It may be finished meanwhile.
        let Ok(parts) = root.read_dir(uploads.join(id)) else {
            continue;
        };
        let is_part =
            |e: &cap_std::fs::DirEntry| e.file_name().to_string_lossy().starts_with("part-");
        for part in parts.flatten().filter(is_part) {
            size += part.metadata().map_or(0, |m| m.len());
        }
    }
    Ok(size)
}

/// The directories in `dir`, with their names.
fn subdirs(dir: &Dir) -> std::io::Result<impl Iterator<Item = (String, Dir)> + use<>> {
    Ok(dir.entries()?.flatten().filter_map(|e| {
        let name = e.file_name().into_string().ok()?;
        Some((name, e.open_dir().ok()?))
    }))
}

/// A page of S3's listing: prefix, delimiter roll-up, marker, max keys.
fn list_index(
    index: &Index,
    prefix: &str,
    delimiter: Option<&str>,
    after: Option<&str>,
    max_keys: usize,
) -> Listing {
    let mut listing = Listing::default();
    if max_keys == 0 {
        return listing;
    }
    // Nothing up to the marker is listed, whether or not it rolls up.
    let start = after.map_or(prefix, |a| a.max(prefix));
    let keys = index
        .range::<str, _>((Bound::Included(start), Bound::Unbounded))
        .map(|(_, meta)| meta)
        .take_while(|m| m.key.starts_with(prefix));
    for meta in keys {
        let rolled_up = delimiter.and_then(|d| {
            let end = meta.key[prefix.len()..].find(d)? + prefix.len() + d.len();
            Some(&meta.key[..end])
        });
        // A key's place in the listing is its common prefix if it rolls
        // up into one. Comparing that (not the key) against the marker
        // keeps a page ending in `a/` from repeating `a/` on the next
        // page because of the keys inside it.
        let position = rolled_up.unwrap_or(&meta.key);
        if after.is_some_and(|a| position <= a)
            || rolled_up.is_some_and(|cp| listing.common_prefixes.last().is_some_and(|l| l == cp))
        {
            continue;
        }
        if listing.objects.len() + listing.common_prefixes.len() == max_keys {
            listing.truncated = true;
            return listing;
        }
        listing.next_marker = Some(position.to_owned());
        match rolled_up {
            Some(cp) => listing.common_prefixes.push(cp.to_owned()),
            None => listing.objects.push(meta.clone()),
        }
    }
    listing.next_marker = None;
    listing
}

/// Stream `parts` of an upload into `out`, returning the concatenated MD5
/// digests of the parts and the total size. Parts are never held in memory
/// whole.
fn concat_parts(
    uploads: &Dir,
    parts: &[(u32, Option<String>)],
    out: &mut cap_std::fs::File,
) -> Result<(Vec<u8>, u64)> {
    let mut part_md5s = Vec::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    for (n, expected) in parts {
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
        let md5 = md5.finalize();
        if let Some(expected) = expected {
            anyhow::ensure!(
                hex::encode(md5) == *expected,
                "part {n} is not the one with that ETag"
            );
        }
        part_md5s.extend_from_slice(&md5);
    }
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
        store
            .commit("p", "b", body, &meta, Precondition::None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn conditional_writes() {
        let dir = tempfile::tempdir().unwrap();
        let store = new_store(&dir);
        store.create_bucket("p", "b").await.unwrap();
        let put = async |etag: &str, precondition: Precondition| {
            let meta = ObjectMeta {
                key: "lock".into(),
                size: 1,
                etag: etag.into(),
                content_type: "text/plain".into(),
                last_modified: OffsetDateTime::now_utc(),
                user_metadata: BTreeMap::new(),
                data: None,
            };
            let body = staged(&store, "x").await;
            store
                .commit("p", "b", body, &meta, precondition)
                .await
                .unwrap()
        };
        assert!(!put("1", Precondition::Matches("1".into())).await);
        assert!(put("1", Precondition::Absent).await);
        assert!(!put("2", Precondition::Absent).await);
        assert!(put("2", Precondition::Matches("1".into())).await);
        assert!(!put("3", Precondition::Matches("1".into())).await);
        assert_eq!(store.head("p", "b", "lock").await.unwrap().etag, "2");
        // Refused writes leave nothing behind.
        assert_eq!(data_files(&dir), 1);
        assert_eq!(
            std::fs::read_dir(dir.path().join(STAGING)).unwrap().count(),
            0
        );
    }

    #[tokio::test]
    async fn writes_to_a_deleted_bucket_fail() {
        let dir = tempfile::tempdir().unwrap();
        let store = new_store(&dir);
        store.create_bucket("p", "b").await.unwrap();
        put(&store, "k").await;
        let meta = store.head("p", "b", "k").await.unwrap();
        let late = staged(&store, "late").await;
        store.trash_bucket("p", "b", "t").await.unwrap();
        assert!(
            store
                .commit("p", "b", late, &meta, Precondition::None)
                .await
                .is_err()
        );
        assert!(!store.bucket_exists("p", "b").await);
        assert!(store.head("p", "b", "k").await.is_none());
    }

    #[tokio::test]
    async fn abandoned_uploads_expire() {
        let dir = tempfile::tempdir().unwrap();
        let store = new_store(&dir);
        store.create_bucket("p", "b").await.unwrap();
        let meta = UploadMeta {
            key: "big".into(),
            content_type: String::new(),
            user_metadata: BTreeMap::new(),
        };
        let id = store.create_upload("p", "b", &meta).await.unwrap();
        let hour = Duration::from_secs(3600);
        assert_eq!(store.expire_uploads(hour).await.unwrap(), 0);
        assert!(store.upload_meta("p", "b", &id).await.is_some());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(store.expire_uploads(Duration::ZERO).await.unwrap(), 1);
        assert!(store.upload_meta("p", "b", &id).await.is_none());
    }

    /// The model is `proofs/Ownlab/Listing.lean`.
    #[test]
    fn listings_match_the_model() {
        let text = |s: &str| match s {
            "-" => String::new(),
            s => String::from_utf8(hex::decode(s).unwrap()).unwrap(),
        };
        let maybe = |s: &str| (s != "none").then(|| text(s));
        let texts = |s: &str| s.split_whitespace().map(text).collect::<Vec<_>>();
        for line in include_str!("../testdata/listing.txt").lines().skip(2) {
            let f: Vec<&str> = line.split('|').collect();
            let index: Index = texts(f[0])
                .into_iter()
                .map(|key| {
                    let meta = ObjectMeta {
                        key: key.clone(),
                        size: 0,
                        etag: String::new(),
                        content_type: String::new(),
                        last_modified: OffsetDateTime::UNIX_EPOCH,
                        user_metadata: BTreeMap::new(),
                        data: None,
                    };
                    (key, meta)
                })
                .collect();
            let (delimiter, after) = (maybe(f[2]), maybe(f[3]));
            let page = list_index(
                &index,
                &text(f[1]),
                delimiter.as_deref(),
                after.as_deref(),
                f[4].parse().unwrap(),
            );
            let keys: Vec<_> = page.objects.into_iter().map(|o| o.key).collect();
            assert_eq!(keys, texts(f[5]), "{line}");
            assert_eq!(page.common_prefixes, texts(f[6]), "{line}");
            assert_eq!(page.truncated.to_string(), f[7], "{line}");
            assert_eq!(page.next_marker, maybe(f[8]), "{line}");
        }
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
        store
            .commit("p", "b", body, &meta, Precondition::None)
            .await
            .unwrap();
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
        let complete = |parts: &[u32], precondition| {
            let parts: Vec<_> = parts.iter().map(|n| (*n, None)).collect();
            let (store, id) = (&store, &id);
            async move {
                store
                    .complete_upload("p", "b", id, &parts, precondition)
                    .await
            }
        };
        let unmet = Precondition::Matches("\"x\"".into());
        assert!(complete(&[1, 2], unmet).await.unwrap().is_none());
        // Another part 2 than the client was told of.
        let replaced = [(1, None), (2, Some(hex::encode(Md5::digest("there"))))];
        let completed = store.complete_upload("p", "b", &id, &replaced, Precondition::None);
        assert!(completed.await.is_err());
        let object = complete(&[1, 2], Precondition::Absent)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(object.size, 11);
        assert!(object.etag.ends_with("-2\""));
        let (_, mut f) = store.open_object("p", "b", "big").await.unwrap();
        let mut body = String::new();
        f.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "hello world");
        assert!(store.upload_meta("p", "b", &id).await.is_none());
        assert!(complete(&[1], Precondition::None).await.is_err());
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
            assert!(
                store
                    .commit(p, b, body, &meta, Precondition::None)
                    .await
                    .is_err(),
                "{p}/{b}"
            );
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
