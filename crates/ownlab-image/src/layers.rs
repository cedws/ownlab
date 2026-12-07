//! Merging OCI layers into a single tar stream.
//!
//! Layers are applied in order. A `.wh.<name>` entry deletes `<name>` (and
//! everything under it) from lower layers. A `.wh..wh..opq` entry makes its
//! directory opaque: everything below it from lower layers is hidden. The
//! result is one tar containing only the surviving entries, which
//! `mkfs.erofs --tar` turns into the root filesystem.

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};

const WHITEOUT_PREFIX: &str = ".wh.";
const OPAQUE_MARKER: &str = ".wh..wh..opq";

/// How a layer blob is compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    Gzip,
}

impl Compression {
    pub fn from_media_type(media_type: &str) -> Result<Self> {
        let suffix = media_type.rsplit(['.', '+']).next().unwrap_or_default();
        if suffix.eq_ignore_ascii_case("gzip") {
            Ok(Self::Gzip)
        } else if suffix.eq_ignore_ascii_case("tar") {
            Ok(Self::None)
        } else {
            anyhow::bail!("unsupported layer media type {media_type} (only tar and tar+gzip)")
        }
    }
}

/// A layer opened for reading.
pub trait LayerSource {
    fn open(&self, index: usize) -> Result<Box<dyn Read>>;
    fn len(&self) -> usize;
}

/// Layer blobs stored as files.
#[derive(Debug)]
pub struct FileLayers(pub Vec<(PathBuf, Compression)>);

impl LayerSource for FileLayers {
    fn open(&self, index: usize) -> Result<Box<dyn Read>> {
        let (path, compression) = &self.0[index];
        let f = std::io::BufReader::new(
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?,
        );
        Ok(match compression {
            Compression::None => Box::new(f),
            Compression::Gzip => Box::new(flate2::read::MultiGzDecoder::new(f)),
        })
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

/// Normalize a tar path: strip `./`, leading `/`, trailing `/`; reject
/// `..` components.
fn normalize(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Normal(p) => out.push(p),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

/// Remove `dir` and all its descendants from `entries`.
fn remove_tree(entries: &mut BTreeMap<PathBuf, (usize, usize)>, dir: &Path, keep_self: bool) {
    let descendants: Vec<PathBuf> = entries
        .range(dir.to_path_buf()..)
        .take_while(|(p, _)| p.starts_with(dir))
        .filter(|(p, _)| !(keep_self && p.as_path() == dir))
        .map(|(p, _)| p.clone())
        .collect();
    for p in descendants {
        entries.remove(&p);
    }
}

/// Pass 1: decide which (layer, entry index) pairs survive.
fn surviving_entries(layers: &dyn LayerSource) -> Result<HashSet<(usize, usize)>> {
    // path -> (layer, entry index)
    let mut entries: BTreeMap<PathBuf, (usize, usize)> = BTreeMap::new();

    for layer in 0..layers.len() {
        let mut archive = tar::Archive::new(layers.open(layer)?);
        for (idx, entry) in archive.entries()?.enumerate() {
            let entry = entry.with_context(|| format!("reading layer {layer}"))?;
            let Some(path) = normalize(&entry.path()?) else {
                continue;
            };
            let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue; // the root directory itself
            };
            let parent = path.parent().unwrap_or(Path::new("")).to_path_buf();

            if name == OPAQUE_MARKER {
                // Hide lower-layer contents of `parent`, keep the dir itself.
                let lower: Vec<PathBuf> = entries
                    .range(parent.clone()..)
                    .take_while(|(p, _)| p.starts_with(&parent))
                    .filter(|(p, (l, _))| *p != &parent && *l < layer)
                    .map(|(p, _)| p.clone())
                    .collect();
                for p in lower {
                    entries.remove(&p);
                }
                continue;
            }
            if let Some(target) = name.strip_prefix(WHITEOUT_PREFIX) {
                remove_tree(&mut entries, &parent.join(target), false);
                continue;
            }

            let is_dir = entry.header().entry_type().is_dir();
            if !is_dir {
                // A file replacing a directory hides the whole subtree.
                remove_tree(&mut entries, &path, false);
            }
            entries.insert(path, (layer, idx));
        }
    }
    Ok(entries.into_values().collect())
}

/// Write the merged tar to `out`.
pub fn merge(layers: &dyn LayerSource, out: impl Write) -> Result<()> {
    let keep = surviving_entries(layers)?;
    let mut builder = tar::Builder::new(out);
    builder.follow_symlinks(false);

    for layer in 0..layers.len() {
        let mut archive = tar::Archive::new(layers.open(layer)?);
        for (idx, entry) in archive.entries()?.enumerate() {
            let mut entry = entry?;
            if !keep.contains(&(layer, idx)) {
                continue;
            }
            let Some(path) = normalize(&entry.path()?) else {
                continue;
            };
            let mut header = entry.header().clone();
            // Long names/links are carried by PAX/GNU extension records that
            // `append_data`/`append_link` regenerate as needed.
            let link = entry.link_name()?.map(std::borrow::Cow::into_owned);
            match link {
                Some(target)
                    if header.entry_type().is_symlink() || header.entry_type().is_hard_link() =>
                {
                    let target = if header.entry_type().is_hard_link() {
                        normalize(&target).unwrap_or(target)
                    } else {
                        target
                    };
                    builder.append_link(&mut header, &path, &target)?;
                }
                _ => builder.append_data(&mut header, &path, &mut entry)?,
            }
        }
    }
    builder.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In-memory uncompressed layers.
    struct MemLayers(Vec<Vec<u8>>);

    impl LayerSource for MemLayers {
        fn open(&self, index: usize) -> Result<Box<dyn Read>> {
            Ok(Box::new(std::io::Cursor::new(self.0[index].clone())))
        }
        fn len(&self) -> usize {
            self.0.len()
        }
    }

    enum E<'a> {
        Dir(&'a str),
        File(&'a str, &'a str),
    }

    fn layer(entries: &[E]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for e in entries {
            let mut h = tar::Header::new_gnu();
            match e {
                E::Dir(p) => {
                    h.set_entry_type(tar::EntryType::Directory);
                    h.set_mode(0o755);
                    h.set_size(0);
                    b.append_data(&mut h, p, std::io::empty()).unwrap();
                }
                E::File(p, content) => {
                    h.set_entry_type(tar::EntryType::Regular);
                    h.set_mode(0o644);
                    h.set_size(content.len() as u64);
                    b.append_data(&mut h, p, content.as_bytes()).unwrap();
                }
            }
        }
        b.into_inner().unwrap()
    }

    fn merged(layers: Vec<Vec<u8>>) -> BTreeMap<String, String> {
        let mut out = Vec::new();
        merge(&MemLayers(layers), &mut out).unwrap();
        let mut archive = tar::Archive::new(std::io::Cursor::new(out));
        let mut files = BTreeMap::new();
        for e in archive.entries().unwrap() {
            let mut e = e.unwrap();
            let path = e.path().unwrap().to_string_lossy().into_owned();
            let mut s = String::new();
            e.read_to_string(&mut s).unwrap();
            files.insert(path, s);
        }
        files
    }

    #[test]
    fn later_layers_override_and_whiteouts_delete() {
        let files = merged(vec![
            layer(&[
                E::Dir("etc/"),
                E::File("etc/a", "1"),
                E::File("etc/b", "1"),
                E::Dir("var/"),
                E::Dir("var/cache/"),
                E::File("var/cache/x", "1"),
            ]),
            layer(&[
                E::File("etc/a", "2"),
                E::File("etc/.wh.b", ""),
                E::File("var/.wh.cache", ""),
                E::File("./new", "2"),
            ]),
        ]);
        assert_eq!(files.get("etc/a").map(String::as_str), Some("2"));
        assert!(!files.contains_key("etc/b"));
        assert!(!files.contains_key("var/cache"));
        assert!(!files.contains_key("var/cache/x"));
        assert!(files.contains_key("var"));
        assert_eq!(files.get("new").map(String::as_str), Some("2"));
        assert!(!files.keys().any(|k| k.contains(".wh.")));
    }

    #[test]
    fn opaque_directories_hide_lower_contents() {
        let files = merged(vec![
            layer(&[
                E::Dir("app/"),
                E::File("app/old", "1"),
                E::File("keep", "1"),
            ]),
            layer(&[
                E::Dir("app/"),
                E::File("app/.wh..wh..opq", ""),
                E::File("app/new", "2"),
            ]),
        ]);
        assert!(!files.contains_key("app/old"));
        assert!(files.contains_key("app/new"));
        assert!(files.contains_key("app"));
        assert!(files.contains_key("keep"));
    }

    #[test]
    fn file_replacing_directory_hides_subtree() {
        let files = merged(vec![
            layer(&[E::Dir("x/"), E::File("x/inner", "1")]),
            layer(&[E::File("x", "file")]),
        ]);
        assert_eq!(files.get("x").map(String::as_str), Some("file"));
        assert!(!files.contains_key("x/inner"));
    }
}
