//! ownlab's built-in OCI registry: push images from CI, run them without a
//! round trip through anyone else's registry.
//!
//! [`Registry`] stores content-addressed blobs and per-repository links, in
//! the layout of the reference implementation (`distribution`):
//!
//! ```text
//! <root>/blobs/sha256/<hex>                                       content
//! <root>/uploads/<uuid>                                           blob uploads in progress
//! <root>/repositories/<repo>/_layers/sha256/<hex>                 blob is in <repo>
//! <root>/repositories/<repo>/_manifests/revisions/sha256/<hex>    manifest is in <repo> (holds its media type)
//! <root>/repositories/<repo>/_manifests/tags/<tag>                tag -> manifest digest
//! ```
//!
//! A blob is only served from repositories it was pushed or mounted to, so
//! a token limited to some repositories can't read others' layers by digest.
//! Repository names, tags, and digests are validated before they become
//! paths (see [`names`]). Blobs and manifests are written to a temporary file
//! and renamed into place, so readers never see a partial one.
//!
//! [`http::router`] serves the distribution API over this store, and
//! [`Registry::resolve_image`] lets the daemon boot images straight from it.

pub mod http;
mod names;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use serde::Deserialize;
use sha2::Digest as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

pub use names::{Digest, Reference, split_image, valid_repository, valid_tag};

/// Manifest media types this registry accepts.
pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
pub const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";

fn is_index(media_type: &str) -> bool {
    media_type == OCI_INDEX || media_type == DOCKER_LIST
}

/// A failed registry operation, with the distribution spec's error code.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("blob unknown to registry")]
    BlobUnknown,
    #[error("blob upload unknown to registry")]
    BlobUploadUnknown,
    #[error("blob upload invalid: {0}")]
    BlobUploadInvalid(String),
    /// The upload has this many bytes; the client sent a range that doesn't
    /// continue it.
    #[error("upload range doesn't continue the upload at {0} bytes")]
    RangeInvalid(u64),
    #[error("provided digest did not match uploaded content")]
    DigestInvalid,
    #[error("manifest unknown")]
    ManifestUnknown,
    #[error("manifest invalid: {0}")]
    ManifestInvalid(String),
    #[error("manifest references unknown {0}")]
    ManifestBlobUnknown(String),
    #[error("repository name not known to registry")]
    NameUnknown,
    #[error("{0}")]
    StorageFull(std::io::Error),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::StorageFull => Self::StorageFull(e),
            _ => Self::Internal(e.into()),
        }
    }
}

type Result<T, E = Error> = std::result::Result<T, E>;

/// A stored manifest.
#[derive(Debug, Clone)]
pub struct StoredManifest {
    pub digest: Digest,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

/// One repository, for listings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositorySummary {
    pub name: String,
    /// Tags with the manifest digest they point at.
    pub tags: Vec<(String, Digest)>,
    /// Manifests stored (tagged or not).
    pub manifests: usize,
}

/// What [`Registry::gc`] deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GcReport {
    pub blobs: u64,
    pub bytes: u64,
}

/// A runnable image resolved from the store, for
/// `ownlab_image::ImageStore::build_local`.
#[derive(Debug, Clone)]
pub struct ResolvedImage {
    /// Digest of the platform's image manifest.
    pub digest: Digest,
    pub config_json: String,
    /// Layer blobs, bottom first, with their media types.
    pub layers: Vec<(PathBuf, String)>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    #[serde(default)]
    media_type: String,
    digest: String,
    #[serde(default)]
    platform: Option<Platform>,
}

#[derive(Debug, Default, Deserialize)]
struct Platform {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
}

/// The parts of an image manifest or index the registry checks.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestDoc {
    #[serde(default)]
    schema_version: Option<u32>,
    #[serde(default)]
    media_type: Option<String>,
    #[serde(default)]
    config: Option<Descriptor>,
    #[serde(default)]
    layers: Vec<Descriptor>,
    #[serde(default)]
    manifests: Vec<Descriptor>,
}

impl ManifestDoc {
    /// Blobs (config and layers) and child manifests it refers to.
    fn references(&self) -> Result<(Vec<Digest>, Vec<Digest>)> {
        let parse = |d: &Descriptor| d.digest.parse::<Digest>().map_err(Error::ManifestInvalid);
        let blobs = self
            .config
            .iter()
            .chain(&self.layers)
            .map(parse)
            .collect::<Result<_>>()?;
        let children = self.manifests.iter().map(parse).collect::<Result<_>>()?;
        Ok((blobs, children))
    }
}

/// A blob upload in progress. Its bytes are hashed as they arrive, so
/// finishing it doesn't read them again.
#[derive(Debug, Clone)]
struct Upload {
    size: u64,
    hasher: sha2::Sha256,
    /// When it was started or last added to.
    active: SystemTime,
}

/// An upload belongs to the repository it was started in.
type UploadEntry = (String, Arc<tokio::sync::Mutex<Upload>>);

#[derive(Debug)]
pub struct Registry {
    root: PathBuf,
    uploads: Mutex<HashMap<String, UploadEntry>>,
    /// Garbage collection takes it exclusively; writes that add references
    /// share it, so a collection never sees half a push.
    gc_lock: tokio::sync::RwLock<()>,
}

/// Blobs younger than this survive garbage collection even if nothing
/// refers to them yet: a push uploads blobs before the manifest that names
/// them.
pub const GC_GRACE: Duration = Duration::from_secs(3600);

impl Registry {
    /// Open (creating if needed) the registry at `root`. Uploads cut short
    /// by a restart are dropped: their sessions lived in memory.
    pub fn open(root: &Path) -> anyhow::Result<Self> {
        for dir in ["blobs/sha256", "repositories"] {
            std::fs::create_dir_all(root.join(dir))
                .with_context(|| format!("creating {}", root.join(dir).display()))?;
        }
        let uploads = root.join("uploads");
        match std::fs::remove_dir_all(&uploads) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).context("clearing old uploads");
            }
            _ => {}
        }
        std::fs::create_dir_all(&uploads)?;
        Ok(Self {
            root: root.to_owned(),
            uploads: Mutex::default(),
            gc_lock: tokio::sync::RwLock::new(()),
        })
    }

    // ----- paths -----

    pub fn blob_path(&self, d: &Digest) -> PathBuf {
        self.root.join("blobs/sha256").join(d.hex())
    }

    fn upload_path(&self, id: &str) -> PathBuf {
        self.root.join("uploads").join(id)
    }

    fn repo_dir(&self, repo: &str) -> PathBuf {
        debug_assert!(valid_repository(repo));
        self.root.join("repositories").join(repo)
    }

    fn layer_link(&self, repo: &str, d: &Digest) -> PathBuf {
        self.repo_dir(repo).join("_layers/sha256").join(d.hex())
    }

    fn revision(&self, repo: &str, d: &Digest) -> PathBuf {
        self.repo_dir(repo)
            .join("_manifests/revisions/sha256")
            .join(d.hex())
    }

    fn tag_path(&self, repo: &str, tag: &str) -> PathBuf {
        debug_assert!(valid_tag(tag));
        self.repo_dir(repo).join("_manifests/tags").join(tag)
    }

    // ----- blobs -----

    /// The size of a blob that is in `repo`.
    pub async fn blob_size(&self, repo: &str, d: &Digest) -> Option<u64> {
        if !exists(&self.layer_link(repo, d)).await {
            return None;
        }
        tokio::fs::metadata(self.blob_path(d))
            .await
            .ok()
            .map(|m| m.len())
    }

    /// Add an existing blob from `from` to `repo` (a cross-repository
    /// mount). False if `from` doesn't have it.
    pub async fn mount(&self, repo: &str, from: &str, d: &Digest) -> Result<bool> {
        let _gc = self.gc_lock.read().await;
        if self.blob_size(from, d).await.is_none() {
            return Ok(false);
        }
        touch(&self.blob_path(d)).await;
        link(&self.layer_link(repo, d), b"").await?;
        Ok(true)
    }

    // ----- uploads -----

    fn upload(&self, repo: &str, id: &str) -> Result<Arc<tokio::sync::Mutex<Upload>>> {
        let uploads = self.uploads.lock().unwrap_or_else(PoisonError::into_inner);
        match uploads.get(id) {
            Some((r, u)) if r == repo => Ok(Arc::clone(u)),
            _ => Err(Error::BlobUploadUnknown),
        }
    }

    fn end_upload(&self, id: &str) {
        self.uploads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }

    /// Start a blob upload in `repo`; returns its ID.
    pub async fn start_upload(&self, repo: &str) -> Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        tokio::fs::File::create(self.upload_path(&id)).await?;
        self.uploads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id.clone(),
                (
                    repo.to_owned(),
                    Arc::new(tokio::sync::Mutex::new(Upload {
                        size: 0,
                        hasher: sha2::Sha256::new(),
                        active: SystemTime::now(),
                    })),
                ),
            );
        Ok(id)
    }

    /// Bytes received so far.
    pub async fn upload_size(&self, repo: &str, id: &str) -> Result<u64> {
        Ok(self.upload(repo, id)?.lock().await.size)
    }

    /// Drop uploads nothing was added to for `max_age`: their clients gave
    /// up on them. Returns how many.
    pub async fn expire_uploads(&self, max_age: Duration) -> usize {
        let expired: Vec<String> = {
            let mut uploads = self.uploads.lock().unwrap_or_else(PoisonError::into_inner);
            let idle = |u: &UploadEntry| {
                // Locked while a request adds to it.
                u.1.try_lock()
                    .is_ok_and(|u| u.active.elapsed().is_ok_and(|idle| idle > max_age))
            };
            uploads
                .extract_if(|_, u| idle(u))
                .map(|(id, _)| id)
                .collect()
        };
        for id in &expired {
            let _ = tokio::fs::remove_file(self.upload_path(id)).await;
        }
        expired.len()
    }

    /// Append `body` to an upload. `start`, from a `Content-Range`, must be
    /// where the upload ends. Returns the new size.
    pub async fn append(
        &self,
        repo: &str,
        id: &str,
        start: Option<u64>,
        body: impl AsyncRead + Unpin,
    ) -> Result<u64> {
        let upload = self.upload(repo, id)?;
        let mut u = upload.lock().await;
        if start.is_some_and(|s| s != u.size) {
            return Err(Error::RangeInvalid(u.size));
        }
        self.write_upload(id, &mut u, body).await?;
        Ok(u.size)
    }

    /// Add `body` to the end of an upload. If it is cut short (even by the
    /// request being dropped), the upload stays as it was: `u` only changes
    /// once everything is written, and the next write starts from there.
    async fn write_upload(
        &self,
        id: &str,
        u: &mut Upload,
        mut body: impl AsyncRead + Unpin,
    ) -> Result<()> {
        let mut file = tokio::fs::OpenOptions::new()
            .append(true)
            .open(self.upload_path(id))
            .await
            .map_err(|_| Error::BlobUploadUnknown)?;
        file.set_len(u.size).await?;
        let mut new = u.clone();
        let mut buf = vec![0u8; 256 * 1024];
        for chunk in 0u64.. {
            let n = body
                .read(&mut buf)
                .await
                .map_err(|e| Error::BlobUploadInvalid(format!("reading the body: {e}")))?;
            if n == 0 {
                break;
            }
            if chunk % 256 == 0 {
                ownlab_storage::check_free_space(&self.root)?;
            }
            file.write_all(&buf[..n]).await?;
            new.hasher.update(&buf[..n]);
            new.size += n as u64;
        }
        file.sync_all().await?;
        // A request that was dropped may have been writing until just now.
        if file.metadata().await?.len() != new.size {
            return Err(Error::BlobUploadInvalid("it was written to twice".into()));
        }
        new.active = SystemTime::now();
        *u = new;
        Ok(())
    }

    /// Append a final `body` (possibly empty) and complete the upload as
    /// blob `digest` of `repo`.
    pub async fn finish(
        &self,
        repo: &str,
        id: &str,
        digest: &Digest,
        body: impl AsyncRead + Unpin,
    ) -> Result<()> {
        let upload = self.upload(repo, id)?;
        let mut u = upload.lock().await;
        let path = self.upload_path(id);
        self.write_upload(id, &mut u, body).await?;
        let actual = Digest::from_hasher(u.hasher.clone());
        if actual != *digest {
            let _ = tokio::fs::remove_file(&path).await;
            self.end_upload(id);
            return Err(Error::DigestInvalid);
        }
        let _gc = self.gc_lock.read().await;
        let blob = self.blob_path(digest);
        if exists(&blob).await {
            // Already stored (e.g. by another repository): keep that copy,
            // and give it a fresh grace period.
            let _ = tokio::fs::remove_file(&path).await;
            touch(&blob).await;
        } else {
            tokio::fs::rename(&path, &blob).await?;
            sync_parent(&blob).await?;
        }
        link(&self.layer_link(repo, digest), b"").await?;
        self.end_upload(id);
        Ok(())
    }

    /// Abandon an upload.
    pub async fn cancel(&self, repo: &str, id: &str) -> Result<()> {
        self.upload(repo, id)?;
        self.end_upload(id);
        let _ = tokio::fs::remove_file(self.upload_path(id)).await;
        Ok(())
    }

    /// Upload a whole blob in one call (tests, and monolithic pushes).
    pub async fn put_blob(&self, repo: &str, data: &[u8]) -> Result<Digest> {
        let id = self.start_upload(repo).await?;
        let digest = Digest::of(data);
        self.finish(repo, &id, &digest, data).await?;
        Ok(digest)
    }

    // ----- manifests -----

    /// Store a manifest under `reference` (a tag, or its own digest). Every
    /// blob and child manifest it names must already be in `repo`.
    pub async fn put_manifest(
        &self,
        repo: &str,
        reference: &Reference,
        content_type: Option<&str>,
        bytes: &[u8],
    ) -> Result<Digest> {
        let digest = Digest::of(bytes);
        if let Reference::Digest(d) = reference
            && *d != digest
        {
            return Err(Error::ManifestInvalid(format!(
                "pushed as {d} but its digest is {digest}"
            )));
        }
        let doc: ManifestDoc = serde_json::from_slice(bytes)
            .map_err(|e| Error::ManifestInvalid(format!("not JSON: {e}")))?;
        if doc.schema_version != Some(2) {
            return Err(Error::ManifestInvalid(
                "only schemaVersion 2 manifests are supported".into(),
            ));
        }
        let media_type = doc
            .media_type
            .clone()
            .or_else(|| content_type.map(|c| c.split(';').next().unwrap_or(c).trim().to_owned()))
            .unwrap_or_default();
        if ![OCI_MANIFEST, OCI_INDEX, DOCKER_MANIFEST, DOCKER_LIST].contains(&media_type.as_str()) {
            return Err(Error::ManifestInvalid(format!(
                "unsupported media type `{media_type}`"
            )));
        }
        if !is_index(&media_type) && !doc.manifests.is_empty() {
            return Err(Error::ManifestInvalid(
                "an image manifest can't list manifests".into(),
            ));
        }

        let _gc = self.gc_lock.read().await;
        let (blobs, children) = doc.references()?;
        for b in &blobs {
            if self.blob_size(repo, b).await.is_none() {
                return Err(Error::ManifestBlobUnknown(format!("blob {b}")));
            }
        }
        for m in &children {
            if !exists(&self.revision(repo, m)).await {
                return Err(Error::ManifestBlobUnknown(format!("manifest {m}")));
            }
        }

        let blob = self.blob_path(&digest);
        if exists(&blob).await {
            touch(&blob).await;
        } else {
            write_atomic(&blob, bytes).await?;
        }
        link(&self.revision(repo, &digest), media_type.as_bytes()).await?;
        if let Reference::Tag(tag) = reference {
            write_atomic(&self.tag_path(repo, tag), digest.to_string().as_bytes()).await?;
        }
        Ok(digest)
    }

    /// The digest a reference points at in `repo`.
    async fn resolve(&self, repo: &str, reference: &Reference) -> Option<Digest> {
        match reference {
            Reference::Digest(d) => Some(d.clone()),
            Reference::Tag(t) => tokio::fs::read_to_string(self.tag_path(repo, t))
                .await
                .ok()?
                .trim()
                .parse()
                .ok(),
        }
    }

    pub async fn manifest(&self, repo: &str, reference: &Reference) -> Result<StoredManifest> {
        let digest = self
            .resolve(repo, reference)
            .await
            .ok_or(Error::ManifestUnknown)?;
        let media_type = tokio::fs::read_to_string(self.revision(repo, &digest))
            .await
            .map_err(|_| Error::ManifestUnknown)?;
        let bytes = tokio::fs::read(self.blob_path(&digest))
            .await
            .map_err(|_| Error::ManifestUnknown)?;
        Ok(StoredManifest {
            digest,
            media_type,
            bytes,
        })
    }

    /// Delete a tag, or a manifest by digest together with the tags that
    /// point at it. Its blobs stay until [`gc`](Self::gc).
    pub async fn delete_manifest(&self, repo: &str, reference: &Reference) -> Result<()> {
        let _gc = self.gc_lock.read().await;
        match reference {
            Reference::Tag(t) => match tokio::fs::remove_file(self.tag_path(repo, t)).await {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::ManifestUnknown),
                r => Ok(r?),
            },
            Reference::Digest(d) => {
                match tokio::fs::remove_file(self.revision(repo, d)).await {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(Error::ManifestUnknown);
                    }
                    r => r?,
                }
                for (tag, target) in self.tag_map(repo).await {
                    if target == *d {
                        let _ = tokio::fs::remove_file(self.tag_path(repo, &tag)).await;
                    }
                }
                Ok(())
            }
        }
    }

    /// Tags of `repo`, sorted.
    pub async fn tags(&self, repo: &str) -> Result<Vec<String>> {
        if !exists(&self.repo_dir(repo)).await {
            return Err(Error::NameUnknown);
        }
        Ok(self.tag_map(repo).await.into_keys().collect())
    }

    async fn tag_map(&self, repo: &str) -> BTreeMap<String, Digest> {
        let mut out = BTreeMap::new();
        for (name, path) in list_dir(&self.repo_dir(repo).join("_manifests/tags")).await {
            if let Ok(s) = tokio::fs::read_to_string(&path).await
                && let Ok(d) = s.trim().parse()
            {
                out.insert(name, d);
            }
        }
        out
    }

    async fn revisions(&self, repo: &str) -> Vec<Digest> {
        list_dir(&self.repo_dir(repo).join("_manifests/revisions/sha256"))
            .await
            .into_iter()
            .filter_map(|(hex, _)| format!("sha256:{hex}").parse().ok())
            .collect()
    }

    /// Every repository, sorted.
    pub async fn repositories(&self) -> Vec<String> {
        let root = self.root.join("repositories");
        let mut out = Vec::new();
        let mut pending = vec![String::new()];
        while let Some(prefix) = pending.pop() {
            for (name, path) in list_dir(&root.join(&prefix)).await {
                if name.starts_with('_') {
                    if !prefix.is_empty() {
                        out.push(prefix.clone());
                    }
                    continue;
                }
                if path.is_dir() {
                    pending.push(if prefix.is_empty() {
                        name
                    } else {
                        format!("{prefix}/{name}")
                    });
                }
            }
        }
        out.sort();
        out.dedup();
        out.retain(|r| valid_repository(r));
        out
    }

    pub async fn summaries(&self) -> Vec<RepositorySummary> {
        let mut out = Vec::new();
        for name in self.repositories().await {
            out.push(RepositorySummary {
                tags: self.tag_map(&name).await.into_iter().collect(),
                manifests: self.revisions(&name).await.len(),
                name,
            });
        }
        out
    }

    /// Bytes of all stored blobs.
    pub async fn usage(&self) -> u64 {
        let mut total = 0;
        for (_, path) in list_dir(&self.root.join("blobs/sha256")).await {
            total += tokio::fs::metadata(path).await.map_or(0, |m| m.len());
        }
        total
    }

    /// Delete blobs no manifest refers to (and that are older than
    /// `grace`, so a push in progress keeps its blobs), and repositories
    /// left with nothing in them.
    pub async fn gc(&self, grace: Duration) -> Result<GcReport> {
        let _gc = self.gc_lock.write().await;
        let mut live = BTreeSet::new();
        let repos = self.repositories().await;
        for repo in &repos {
            for d in self.revisions(repo).await {
                // Without knowing what a manifest refers to, nothing can be
                // deleted.
                let unreadable = || {
                    format!(
                        "reading manifest {d} of {repo}, so nothing was deleted (delete the manifest if it is damaged)"
                    )
                };
                let bytes = tokio::fs::read(self.blob_path(&d))
                    .await
                    .with_context(unreadable)?;
                let doc: ManifestDoc = serde_json::from_slice(&bytes).with_context(unreadable)?;
                live.extend(doc.references()?.0);
                live.insert(d);
            }
        }
        let mut report = GcReport::default();
        let now = SystemTime::now();
        for (hex, path) in list_dir(&self.root.join("blobs/sha256")).await {
            let Ok(d) = format!("sha256:{hex}").parse::<Digest>() else {
                continue;
            };
            let Ok(meta) = tokio::fs::metadata(&path).await else {
                continue;
            };
            let young = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .is_none_or(|age| age < grace);
            if live.contains(&d) || young {
                continue;
            }
            tokio::fs::remove_file(&path).await?;
            report.blobs += 1;
            report.bytes += meta.len();
        }
        // Links to blobs that are gone, then repositories with no manifests
        // and no blobs.
        for repo in &repos {
            let layers = self.repo_dir(repo).join("_layers/sha256");
            for (hex, path) in list_dir(&layers).await {
                if !self.root.join("blobs/sha256").join(&hex).exists() {
                    let _ = tokio::fs::remove_file(path).await;
                }
            }
            if self.revisions(repo).await.is_empty() && list_dir(&layers).await.is_empty() {
                self.remove_repository(repo).await;
            }
        }
        if report.blobs > 0 {
            tracing::info!(
                blobs = report.blobs,
                bytes = report.bytes,
                "registry: garbage collected"
            );
        }
        Ok(report)
    }

    /// Remove what is `repo`'s own. Repositories can be nested: that of
    /// `a/b` is in the directory of `a`.
    async fn remove_repository(&self, repo: &str) {
        let dir = self.repo_dir(repo);
        for own in ["_manifests", "_layers"] {
            let _ = tokio::fs::remove_dir_all(dir.join(own)).await;
        }
        let root = self.root.join("repositories");
        for dir in dir.ancestors().take_while(|dir| *dir != root) {
            // Fails if anything is in it.
            if tokio::fs::remove_dir(dir).await.is_err() {
                break;
            }
        }
    }

    /// Resolve `repo:reference` to a runnable image for `arch` (Go's
    /// architecture names: `amd64`, `arm64`, ...), choosing from a
    /// multi-platform index as needed.
    pub async fn resolve_image(
        &self,
        repo: &str,
        reference: &Reference,
        arch: &str,
    ) -> anyhow::Result<ResolvedImage> {
        let mut m = self
            .manifest(repo, reference)
            .await
            .with_context(|| format!("{repo}:{reference} is not in the registry"))?;
        if is_index(&m.media_type) {
            let doc: ManifestDoc = serde_json::from_slice(&m.bytes)?;
            let pick = doc
                .manifests
                .iter()
                .find(|d| {
                    d.platform
                        .as_ref()
                        .is_some_and(|p| p.os == "linux" && p.architecture == arch)
                })
                .with_context(|| format!("{repo}:{reference} has no linux/{arch} image"))?;
            let child: Reference =
                Reference::Digest(pick.digest.parse().map_err(anyhow::Error::msg)?);
            m = self.manifest(repo, &child).await.with_context(|| {
                format!("{repo}:{reference}: linux/{arch} manifest {child} is missing")
            })?;
            if is_index(&m.media_type) {
                anyhow::bail!("{repo}:{reference}: nested indexes are not supported");
            }
        }
        let doc: ManifestDoc = serde_json::from_slice(&m.bytes)?;
        let config = doc
            .config
            .as_ref()
            .with_context(|| format!("{repo}:{reference}: manifest has no config"))?;
        let config_digest: Digest = config.digest.parse().map_err(anyhow::Error::msg)?;
        let config_json = tokio::fs::read_to_string(self.blob_path(&config_digest))
            .await
            .with_context(|| format!("{repo}:{reference}: reading config {config_digest}"))?;
        let mut layers = Vec::new();
        for l in &doc.layers {
            let d: Digest = l.digest.parse().map_err(anyhow::Error::msg)?;
            let path = self.blob_path(&d);
            anyhow::ensure!(path.exists(), "{repo}:{reference}: layer {d} is missing");
            layers.push((path, l.media_type.clone()));
        }
        Ok(ResolvedImage {
            digest: m.digest,
            config_json,
            layers,
        })
    }
}

/// The architecture of this host, as image platforms name it.
pub fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        "riscv64" => "riscv64",
        "s390x" => "s390x",
        "powerpc64" => "ppc64le",
        other => other,
    }
}

async fn exists(p: &Path) -> bool {
    tokio::fs::try_exists(p).await.unwrap_or(false)
}

/// Reset a file's modification time (the start of its gc grace period).
async fn touch(p: &Path) {
    let p = p.to_owned();
    let _ = tokio::task::spawn_blocking(move || {
        std::fs::File::options()
            .write(true)
            .open(p)
            .and_then(|f| f.set_modified(SystemTime::now()))
    })
    .await;
}

/// Have a file's name on disk.
async fn sync_parent(p: &Path) -> std::io::Result<()> {
    match p.parent() {
        Some(parent) => tokio::fs::File::open(parent).await?.sync_all().await,
        None => Ok(()),
    }
}

/// Write a small link file (creating directories), atomically.
async fn link(p: &Path, content: &[u8]) -> Result<()> {
    write_atomic(p, content).await
}

async fn write_atomic(p: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = p.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let tmp = p.with_file_name(format!(
        ".{}.{}",
        p.file_name().unwrap_or_default().to_string_lossy(),
        uuid::Uuid::new_v4()
    ));
    // Synced before it has its name: a blob that is there is taken to be
    // whole, and never written again.
    let written = async {
        let mut file = tokio::fs::File::create(&tmp).await?;
        file.write_all(content).await?;
        file.sync_all().await?;
        tokio::fs::rename(&tmp, p).await
    };
    if let Err(e) = written.await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e.into());
    }
    Ok(sync_parent(p).await?)
}

/// Entries of a directory (none if it doesn't exist), skipping temporary
/// files.
async fn list_dir(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else {
        return out;
    };
    while let Ok(Some(e)) = rd.next_entry().await {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with('.') {
            out.push((name, e.path()));
        }
    }
    out.sort();
    out
}

/// A new registry token: 32 random bytes, hex, with a prefix that makes
/// leaked ones easy to recognize.
pub fn generate_token() -> anyhow::Result<String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("generating a token: {e}"))?;
    Ok(format!("olr_{}", hex::encode(b)))
}

/// What is stored of a token: its SHA-256 (tokens are random, so no
/// slow hash is needed).
pub fn hash_token(token: &str) -> String {
    hex::encode(sha2::Sha256::digest(token.as_bytes()))
}

/// Whether `token` matches a stored hash, in constant time.
pub fn token_matches(hash: &str, token: &str) -> bool {
    use subtle::ConstantTimeEq;
    hash.as_bytes().ct_eq(hash_token(token).as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn registry() -> (tempfile::TempDir, Registry) {
        let dir = tempfile::tempdir().unwrap();
        let r = Registry::open(dir.path()).unwrap();
        (dir, r)
    }

    fn image_manifest(config: &Digest, layers: &[&Digest]) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": config.to_string(), "size": 2 },
            "layers": layers.iter().map(|d| json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": d.to_string(), "size": 1 })).collect::<Vec<_>>(),
        }))
        .unwrap()
    }

    fn tag(t: &str) -> Reference {
        Reference::Tag(t.into())
    }

    #[tokio::test]
    async fn chunked_upload_checks_ranges_and_digest() {
        let (_dir, r) = registry();
        let id = r.start_upload("app").await.unwrap();
        assert_eq!(
            r.append("app", &id, Some(0), &b"hello "[..]).await.unwrap(),
            6
        );
        // A chunk that doesn't continue the upload is refused.
        assert!(matches!(
            r.append("app", &id, Some(2), &b"x"[..]).await,
            Err(Error::RangeInvalid(6))
        ));
        // Another repository can't touch it.
        assert!(matches!(
            r.append("other", &id, None, &b"x"[..]).await,
            Err(Error::BlobUploadUnknown)
        ));
        let d = Digest::of(b"hello world");
        assert!(matches!(
            r.finish("app", &id, &Digest::of(b"nope"), &b"world"[..])
                .await,
            Err(Error::DigestInvalid)
        ));
        // A failed finish ends the upload.
        assert!(r.upload_size("app", &id).await.is_err());

        let id = r.start_upload("app").await.unwrap();
        r.append("app", &id, None, &b"hello "[..]).await.unwrap();
        r.finish("app", &id, &d, &b"world"[..]).await.unwrap();
        assert_eq!(r.blob_size("app", &d).await, Some(11));
        // Blobs are per repository until mounted.
        assert_eq!(r.blob_size("other", &d).await, None);
        assert!(r.mount("other", "app", &d).await.unwrap());
        assert_eq!(r.blob_size("other", &d).await, Some(11));
        assert!(!r.mount("third", "nowhere", &d).await.unwrap());
    }

    /// The model is `proofs/Ownlab/Registry.lean`.
    #[tokio::test]
    async fn what_was_pushed_stays_as_the_model_says() {
        let cases = include_str!("../testdata/registry.txt").split("case ");
        let blob = |name: &str| Digest::of(name.as_bytes());
        let image = |layers: &[&str]| {
            let layers: Vec<Digest> = layers.iter().map(|l| blob(l)).collect();
            image_manifest(&layers[0], &layers[1..].iter().collect::<Vec<_>>())
        };
        let (m1, m2, m3) = (image(&["x", "y"]), image(&["y", "z"]), image(&["x"]));
        let index = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": [
                { "digest": Digest::of(&m1).to_string() },
                { "digest": Digest::of(&m3).to_string() },
            ],
        }));
        let manifests = [("i", index.unwrap()), ("m1", m1), ("m2", m2), ("m3", m3)];
        let manifests = BTreeMap::from(manifests);
        let commas = |l: Vec<String>| {
            if l.is_empty() {
                "none".to_owned()
            } else {
                l.join(",")
            }
        };
        for case in cases.skip(1) {
            let (_dir, r) = registry();
            for line in case.lines().skip(1) {
                let l: Vec<&str> = line.split(' ').collect();
                // Some are refused.
                match l[..] {
                    ["upload", repo, d] => drop(r.put_blob(repo, d.as_bytes()).await.unwrap()),
                    ["mount", repo, from, d] => drop(r.mount(repo, from, &blob(d)).await.unwrap()),
                    ["put", repo, to, m] => {
                        let bytes = &manifests[m];
                        let to = match to {
                            "-" => Reference::Digest(Digest::of(bytes)),
                            to => tag(to),
                        };
                        let _ = r.put_manifest(repo, &to, None, bytes).await;
                    }
                    ["untag", repo, t] => drop(r.delete_manifest(repo, &tag(t)).await),
                    ["delete", repo, m] => {
                        let m = Reference::Digest(Digest::of(&manifests[m]));
                        let _ = r.delete_manifest(repo, &m).await;
                    }
                    ["gc", "old"] => drop(r.gc(Duration::ZERO).await.unwrap()),
                    ["gc", _] => drop(r.gc(GC_GRACE).await.unwrap()),
                    ["=", repo, ..] => {
                        let mut blobs = Vec::new();
                        for d in ["x", "y", "z"] {
                            if r.blob_size(repo, &blob(d)).await.is_some() {
                                blobs.push(d.to_owned());
                            }
                        }
                        let mut there = Vec::new();
                        let mut tags = Vec::new();
                        for (name, bytes) in &manifests {
                            let m = Reference::Digest(Digest::of(bytes));
                            if let Ok(m) = r.manifest(repo, &m).await {
                                assert_eq!(m.bytes, *bytes);
                                there.push((*name).to_owned());
                            }
                        }
                        for t in ["v1", "v2"] {
                            if let Ok(m) = r.manifest(repo, &tag(t)).await {
                                let name = manifests.iter().find(|(_, b)| **b == m.bytes);
                                tags.push(format!("{t}:{}", name.unwrap().0));
                            }
                        }
                        let got = [blobs, there, tags].map(commas).join(" ");
                        assert_eq!(got, l[2..].join(" "), "{line} in case {case}");
                    }
                    _ => panic!("{line}"),
                }
            }
        }
    }

    #[tokio::test]
    async fn interrupted_chunks_roll_back() {
        struct Fails(bool);
        impl AsyncRead for Fails {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.0 {
                    return std::task::Poll::Ready(Err(std::io::Error::other("cut")));
                }
                self.0 = true;
                buf.put_slice(b"partial");
                std::task::Poll::Ready(Ok(()))
            }
        }
        let (_dir, r) = registry();
        let id = r.start_upload("app").await.unwrap();
        r.append("app", &id, None, &b"ok"[..]).await.unwrap();
        assert!(r.append("app", &id, None, Fails(false)).await.is_err());
        assert_eq!(r.upload_size("app", &id).await.unwrap(), 2);
        let done = Digest::of(b"ok!");
        assert!(r.finish("app", &id, &done, Fails(false)).await.is_err());
        r.finish("app", &id, &Digest::of(b"ok!"), &b"!"[..])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn manifests_tags_and_resolution() {
        let (_dir, r) = registry();
        let config = r.put_blob("team/app", b"{}").await.unwrap();
        let layer = r.put_blob("team/app", b"L").await.unwrap();
        let missing = Digest::of(b"missing");

        // Every referenced blob must be in the repository.
        assert!(matches!(
            r.put_manifest(
                "team/app",
                &tag("v1"),
                None,
                &image_manifest(&config, &[&missing])
            )
            .await,
            Err(Error::ManifestBlobUnknown(_))
        ));
        let m = image_manifest(&config, &[&layer]);
        let d = r
            .put_manifest("team/app", &tag("v1"), None, &m)
            .await
            .unwrap();
        assert_eq!(r.manifest("team/app", &tag("v1")).await.unwrap().bytes, m);
        assert_eq!(
            r.manifest("team/app", &Reference::Digest(d.clone()))
                .await
                .unwrap()
                .media_type,
            OCI_MANIFEST
        );
        // Pushing by digest must match the content.
        assert!(
            r.put_manifest("team/app", &Reference::Digest(missing.clone()), None, &m)
                .await
                .is_err()
        );

        // A multi-platform index with an attestation, as buildx pushes.
        let index = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": [
                { "mediaType": OCI_MANIFEST, "digest": d.to_string(), "size": m.len(),
                  "platform": { "os": "unknown", "architecture": "unknown" } },
                { "mediaType": OCI_MANIFEST, "digest": d.to_string(), "size": m.len(),
                  "platform": { "os": "linux", "architecture": host_arch() } },
            ],
        }))
        .unwrap();
        r.put_manifest("team/app", &tag("latest"), None, &index)
            .await
            .unwrap();
        let img = r
            .resolve_image("team/app", &tag("latest"), host_arch())
            .await
            .unwrap();
        assert_eq!(img.digest, d);
        assert_eq!(img.config_json, "{}");
        assert_eq!(
            img.layers,
            vec![(
                r.blob_path(&layer),
                "application/vnd.oci.image.layer.v1.tar+gzip".into()
            )]
        );
        assert!(
            r.resolve_image("team/app", &tag("latest"), "mips")
                .await
                .is_err()
        );

        assert_eq!(r.tags("team/app").await.unwrap(), ["latest", "v1"]);
        assert_eq!(r.repositories().await, ["team/app"]);
        assert!(matches!(r.tags("nope").await, Err(Error::NameUnknown)));

        // Deleting by digest drops the tags pointing at it.
        r.delete_manifest("team/app", &Reference::Digest(d))
            .await
            .unwrap();
        assert_eq!(r.tags("team/app").await.unwrap(), ["latest"]);
    }

    #[tokio::test]
    async fn gc_keeps_referenced_and_young_blobs() {
        let (_dir, r) = registry();
        let config = r.put_blob("app", b"{}").await.unwrap();
        let layer = r.put_blob("app", b"L").await.unwrap();
        let stray = r.put_blob("app", b"stray").await.unwrap();
        let m = image_manifest(&config, &[&layer]);
        r.put_manifest("app", &tag("v1"), None, &m).await.unwrap();

        // Within the grace period, nothing goes.
        assert_eq!(r.gc(GC_GRACE).await.unwrap(), GcReport::default());
        let report = r.gc(Duration::ZERO).await.unwrap();
        assert_eq!(report, GcReport { blobs: 1, bytes: 5 });
        assert!(!r.blob_path(&stray).exists());
        assert!(r.blob_path(&layer).exists());
        assert_eq!(r.blob_size("app", &stray).await, None);

        // Once the manifest is gone, so are its blobs and the repository.
        r.delete_manifest("app", &tag("v1")).await.unwrap();
        let d = Digest::of(&m);
        r.delete_manifest("app", &Reference::Digest(d))
            .await
            .unwrap();
        assert_eq!(r.gc(Duration::ZERO).await.unwrap().blobs, 3);
        assert_eq!(r.repositories().await, Vec::<String>::new());
    }

    #[tokio::test]
    async fn gc_deletes_nothing_if_a_manifest_is_unreadable() {
        let (_dir, r) = registry();
        let config = r.put_blob("app", b"{}").await.unwrap();
        let layer = r.put_blob("app", b"L").await.unwrap();
        let m = image_manifest(&config, &[&layer]);
        let d = r.put_manifest("app", &tag("v1"), None, &m).await.unwrap();
        std::fs::write(r.blob_path(&d), "damaged").unwrap();
        assert!(r.gc(Duration::ZERO).await.is_err());
        assert!(r.blob_path(&layer).exists());
    }

    #[tokio::test]
    async fn abandoned_uploads_expire() {
        let (_dir, r) = registry();
        let id = r.start_upload("app").await.unwrap();
        assert_eq!(r.expire_uploads(Duration::from_secs(60)).await, 0);
        assert_eq!(r.expire_uploads(Duration::ZERO).await, 1);
        assert!(r.upload_size("app", &id).await.is_err());
        assert!(!r.upload_path(&id).exists());
    }

    #[test]
    fn tokens() {
        let t = generate_token().unwrap();
        assert!(t.starts_with("olr_") && t.len() == 68);
        let h = hash_token(&t);
        assert!(token_matches(&h, &t));
        assert!(!token_matches(&h, "olr_wrong"));
    }
}
