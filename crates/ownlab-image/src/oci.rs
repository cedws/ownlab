//! Pulling OCI images and building their EROFS root filesystems.
//!
//! Layout under the store directory:
//!
//! ```text
//! oci/refs/<hash of reference>        -> manifest digest (last successful pull)
//! oci/<digest>/rootfs.erofs
//! oci/<digest>/image.json             (ContainerImage)
//! ```

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference};
use serde::Deserialize;
use tokio::process::Command;

/// How long a resolved tag is reused without asking the registry.
const REF_FRESHNESS: std::time::Duration = std::time::Duration::from_secs(300);

use crate::layers::{self, Compression, FileLayers};
use crate::{ContainerImage, ImageConfig, ImageStore, LocalImage, safe_name};

/// The parts of the OCI image config we read.
#[derive(Debug, Default, Deserialize)]
struct OciConfigFile {
    #[serde(default)]
    config: Option<OciRuntimeConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct OciRuntimeConfig {
    #[serde(default)]
    entrypoint: Option<Vec<String>>,
    #[serde(default)]
    cmd: Option<Vec<String>>,
    #[serde(default)]
    env: Option<Vec<String>>,
    #[serde(default)]
    working_dir: Option<String>,
    #[serde(default)]
    user: Option<String>,
}

impl ImageStore {
    pub(crate) fn oci_dir(&self) -> PathBuf {
        self.dir.join("oci")
    }

    /// Pull `reference` (if needed) and return a bootable image.
    ///
    /// The registry is consulted on every call so tags move forward; if it
    /// can't be reached, the last image pulled for the reference is used.
    pub async fn pull_container(&self, reference: &str) -> Result<ContainerImage> {
        let _guard = self.lock(reference).await;

        let refs_dir = self.oci_dir().join("refs");
        tokio::fs::create_dir_all(&refs_dir).await?;
        let ref_file = refs_dir.join(safe_name(reference));

        // A tag resolved recently is trusted without asking the registry
        // again, so restarts and job runs don't wait on the network.
        let fresh = std::fs::metadata(&ref_file)
            .and_then(|m| m.modified())
            .is_ok_and(|t| t.elapsed().is_ok_and(|age| age < REF_FRESHNESS));
        if fresh
            && let Ok(digest) = tokio::fs::read_to_string(&ref_file).await
            && let Ok(image) = self.load(digest.trim()).await
            && image.format >= crate::IMAGE_FORMAT
        {
            return Ok(image);
        }

        match self.pull_uncached(reference).await {
            Ok(image) => {
                tokio::fs::write(&ref_file, &image.digest).await?;
                Ok(image)
            }
            Err(e) => {
                if let Ok(digest) = tokio::fs::read_to_string(&ref_file).await
                    && let Ok(image) = self.load(digest.trim()).await
                {
                    tracing::warn!(%reference, error = %format!("{e:#}"), "registry unavailable, using cached image");
                    return Ok(image);
                }
                Err(e)
            }
        }
    }

    /// The last image pulled for `reference`, if it is still here.
    pub async fn last_container(&self, reference: &str) -> Option<ContainerImage> {
        let _guard = self.lock(reference).await;
        let ref_file = self.oci_dir().join("refs").join(safe_name(reference));
        let digest = tokio::fs::read_to_string(&ref_file).await.ok()?;
        let image = self.load(digest.trim()).await.ok()?;
        (image.format >= crate::IMAGE_FORMAT).then_some(image)
    }

    async fn load(&self, digest: &str) -> Result<ContainerImage> {
        let path = self
            .oci_dir()
            .join(digest.replace(':', "-"))
            .join("image.json");
        let data = tokio::fs::read(&path).await?;
        let image: ContainerImage = serde_json::from_slice(&data)?;
        if !image.rootfs.exists() {
            bail!("rootfs missing");
        }
        // In use: see `gc`.
        crate::touch(&path);
        Ok(image)
    }

    async fn pull_uncached(&self, reference: &str) -> Result<ContainerImage> {
        let parsed: Reference = reference
            .parse()
            .with_context(|| format!("invalid image reference `{reference}`"))?;
        let client = Client::new(ClientConfig {
            protocol: ClientProtocol::Https,
            ..ClientConfig::default()
        });
        let auth = RegistryAuth::Anonymous;

        let (manifest, digest, config_json) = client
            .pull_manifest_and_config(&parsed, &auth)
            .await
            .with_context(|| format!("fetching manifest of {reference}"))?;

        // Another reference may name the same image.
        let _building = self.lock(&digest).await;
        // Reuse the cached build unless it was built in an older way (the
        // stale build still serves as the offline fallback until replaced).
        if let Ok(image) = self.load(&digest).await
            && image.format >= crate::IMAGE_FORMAT
        {
            return Ok(image);
        }
        tracing::info!(%reference, %digest, layers = manifest.layers.len(), "pulling image");

        let work = self.work_dir(&digest).await?;
        let mut files = Vec::new();
        for (i, layer) in manifest.layers.iter().enumerate() {
            let compression = Compression::from_media_type(&layer.media_type)?;
            let path = work.join(format!("layer-{i}"));
            let mut out = tokio::fs::File::create(&path).await?;
            client
                .pull_blob(&parsed, layer, &mut out)
                .await
                .with_context(|| format!("downloading layer {}", layer.digest))?;
            files.push((path, compression));
        }
        self.build(reference, &digest, &work, files, &config_json)
            .await
    }

    /// Build a bootable image from an image whose layers are already on
    /// this host (ownlab's own registry). Nothing is downloaded or copied:
    /// the layers are read where they are.
    pub async fn build_local(&self, reference: &str, image: LocalImage) -> Result<ContainerImage> {
        let _building = self.lock(&image.digest).await;
        if let Ok(built) = self.load(&image.digest).await
            && built.format >= crate::IMAGE_FORMAT
        {
            return Ok(ContainerImage {
                reference: reference.to_owned(),
                ..built
            });
        }
        tracing::info!(%reference, digest = %image.digest, layers = image.layers.len(), "building image from the local registry");
        let files = image
            .layers
            .into_iter()
            .map(|(path, media_type)| Ok((path, Compression::from_media_type(&media_type)?)))
            .collect::<Result<Vec<_>>>()?;
        let work = self.work_dir(&image.digest).await?;
        self.build(reference, &image.digest, &work, files, &image.config_json)
            .await
    }

    /// An empty directory to build the image with manifest `digest` in.
    async fn work_dir(&self, digest: &str) -> Result<PathBuf> {
        let work = self
            .oci_dir()
            .join(digest.replace(':', "-"))
            .with_extension("partial");
        let _ = tokio::fs::remove_dir_all(&work).await;
        tokio::fs::create_dir_all(&work).await?;
        Ok(work)
    }

    /// Merge `files` (layer tars, bottom first) into an EROFS image in
    /// `work`, then move `work` into place as the image `digest`.
    async fn build(
        &self,
        reference: &str,
        digest: &str,
        work: &Path,
        files: Vec<(PathBuf, Compression)>,
        config_json: &str,
    ) -> Result<ContainerImage> {
        let image_dir = self.oci_dir().join(digest.replace(':', "-"));

        // Merge layers into one tar (CPU-bound; off the async runtime).
        let merged = work.join("rootfs.tar");
        let merged_clone = merged.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let out = std::io::BufWriter::new(std::fs::File::create(&merged_clone)?);
            layers::merge(&FileLayers(files), out)
        })
        .await??;

        let rootfs = work.join("rootfs.erofs");
        let output = Command::new(&self.tools.mkfs_erofs)
            .arg("-d0")
            .arg("--tar=f")
            // A fixed build time keeps images reproducible; files keep their
            // own mtimes (servers derive ETag/Last-Modified from them).
            .arg("-T0")
            .arg("--mkfs-time")
            .arg(&rootfs)
            .arg(&merged)
            .kill_on_drop(true)
            .output()
            .await
            .context("running mkfs.erofs")?;
        if !output.status.success() {
            bail!(
                "mkfs.erofs failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // Keep only the EROFS image.
        for entry in std::fs::read_dir(work)?.flatten() {
            if entry.file_name() != "rootfs.erofs" {
                let _ = std::fs::remove_file(entry.path());
            }
        }

        let config: OciConfigFile = serde_json::from_str(config_json).unwrap_or_default();
        let rc = config.config.unwrap_or_default();
        let mut image = ContainerImage {
            reference: reference.to_owned(),
            digest: digest.to_owned(),
            rootfs: image_dir.join("rootfs.erofs"),
            config: ImageConfig {
                entrypoint: rc.entrypoint.unwrap_or_default(),
                cmd: rc.cmd.unwrap_or_default(),
                env: rc.env.unwrap_or_default(),
                workdir: rc.working_dir.unwrap_or_default(),
                user: rc.user.unwrap_or_default(),
            },
            format: crate::IMAGE_FORMAT,
        };
        tokio::fs::write(work.join("image.json"), serde_json::to_vec_pretty(&image)?).await?;
        // An image that is there is taken to be whole, also after the host
        // lost power.
        for path in [&rootfs, &work.join("image.json"), work] {
            tokio::fs::File::open(path).await?.sync_all().await?;
        }
        let _ = tokio::fs::remove_dir_all(&image_dir).await;
        tokio::fs::rename(work, &image_dir).await?;
        image.rootfs = image_dir.join("rootfs.erofs");
        Ok(image)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_last_image_is_found_without_a_registry() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::new(
            dir.path().to_owned(),
            crate::Tools {
                mkfs_erofs: "false".into(),
                qemu_img: "false".into(),
            },
        );
        let name = "registry.invalid/a:latest";
        assert!(store.last_container(name).await.is_none());

        let image = store.oci_dir().join("sha256-1");
        let refs = store.oci_dir().join("refs");
        std::fs::create_dir_all(&image).unwrap();
        std::fs::create_dir_all(&refs).unwrap();
        std::fs::write(refs.join(safe_name(name)), "sha256:1").unwrap();
        let save = |format: u32| {
            let json = serde_json::json!({
                "reference": name, "digest": "sha256:1", "rootfs": image.join("rootfs"),
                "config": ImageConfig::default(), "format": format,
            });
            std::fs::write(image.join("image.json"), json.to_string()).unwrap();
        };
        save(crate::IMAGE_FORMAT);
        assert!(store.last_container(name).await.is_none(), "no rootfs");
        std::fs::write(image.join("rootfs"), "").unwrap();
        let found = store.last_container(name).await.unwrap();
        assert_eq!(found.digest, "sha256:1");

        // One that was built in an older way is built anew.
        save(crate::IMAGE_FORMAT - 1);
        assert!(store.last_container(name).await.is_none());
    }
}
