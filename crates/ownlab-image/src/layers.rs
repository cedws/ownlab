//! Merging OCI layers into a single tar stream.
//!
//! Layers are applied in order. A `.wh.<name>` entry deletes `<name>` (and
//! everything under it) from lower layers. A `.wh..wh..opq` entry makes its
//! directory opaque: everything below it from lower layers is hidden. The
//! result is one tar containing only the surviving entries, which
//! `mkfs.erofs --tar` turns into the root filesystem.

use std::collections::{BTreeMap, HashMap, hash_map};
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

/// Where an entry is: its layer, and its index in it.
type Position = (usize, usize);

/// A path of the merged filesystem.
#[derive(Debug, Clone, Copy)]
struct Node {
    /// The entry that made it.
    entry: Position,
    /// The entry holding its content: the same one, except for hard links,
    /// which keep the content they were made with when a later layer
    /// replaces or deletes their target.
    content: Position,
}

/// Remove what is under `dir` (and `dir` itself unless `keep_self`).
fn remove_tree(nodes: &mut BTreeMap<PathBuf, Node>, dir: &Path, keep_self: bool) {
    let gone: Vec<PathBuf> = nodes
        .range(dir.to_path_buf()..)
        .take_while(|(p, _)| p.starts_with(dir))
        .filter(|(p, _)| !(keep_self && p.as_path() == dir))
        .map(|(p, _)| p.clone())
        .collect();
    for p in gone {
        nodes.remove(&p);
    }
}

/// Pass 1: the paths that survive all layers.
fn surviving(layers: &dyn LayerSource) -> Result<BTreeMap<PathBuf, Node>> {
    let mut nodes: BTreeMap<PathBuf, Node> = BTreeMap::new();
    for layer in 0..layers.len() {
        let mut archive = tar::Archive::new(layers.open(layer)?);
        // Whiteouts only hide lower layers, wherever they are in their own:
        // apply the layer's entries after them.
        let mut added = Vec::new();
        for (idx, entry) in archive.entries()?.enumerate() {
            let entry = entry.with_context(|| format!("reading layer {layer}"))?;
            let Some(path) = normalize(&entry.path()?) else {
                continue;
            };
            let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue; // the root directory itself
            };
            let parent = path.parent().unwrap_or(Path::new(""));
            if name == OPAQUE_MARKER {
                remove_tree(&mut nodes, parent, true);
            } else if let Some(target) = name.strip_prefix(WHITEOUT_PREFIX) {
                remove_tree(&mut nodes, &parent.join(target), false);
            } else {
                let kind = entry.header().entry_type();
                let target = kind.is_hard_link().then(|| entry.link_name()).transpose()?;
                let target = target.flatten().and_then(|t| normalize(&t));
                added.push((path, (layer, idx), kind, target));
            }
        }
        for (path, entry, kind, target) in added {
            let content = if kind.is_hard_link() {
                let target = target.unwrap_or_default();
                nodes
                    .get(&target)
                    .with_context(|| {
                        format!(
                            "layer {layer}: {} is a hard link to {}, which doesn't exist",
                            path.display(),
                            target.display()
                        )
                    })?
                    .content
            } else {
                entry
            };
            if !kind.is_dir() {
                // A file replacing a directory hides the whole subtree.
                remove_tree(&mut nodes, &path, false);
            }
            nodes.insert(path, Node { entry, content });
        }
    }
    Ok(nodes)
}

/// Write the merged tar to `out`.
pub fn merge(layers: &dyn LayerSource, out: impl Write) -> Result<()> {
    // Which path each content is written at (its own, or if that is gone,
    // the first link to it), and the links to it from other paths.
    let mut files: HashMap<Position, PathBuf> = HashMap::new();
    let mut links: HashMap<Position, (PathBuf, Position)> = HashMap::new();
    let mut nodes: Vec<(PathBuf, Node)> = surviving(layers)?.into_iter().collect();
    nodes.sort_by_key(|(_, n)| n.entry);
    for (path, node) in nodes {
        match files.entry(node.content) {
            hash_map::Entry::Vacant(e) => {
                e.insert(path);
            }
            hash_map::Entry::Occupied(_) => {
                links.insert(node.entry, (path, node.content));
            }
        }
    }

    let mut builder = tar::Builder::new(out);
    builder.follow_symlinks(false);
    for layer in 0..layers.len() {
        let mut archive = tar::Archive::new(layers.open(layer)?);
        for (idx, entry) in archive.entries()?.enumerate() {
            let mut entry = entry?;
            let position = (layer, idx);
            let mut header = entry.header().clone();
            // Long names/links are carried by PAX/GNU extension records that
            // `append_data`/`append_link` regenerate as needed.
            if let Some((path, content)) = links.get(&position) {
                builder.append_link(&mut header, path, &files[content])?;
            } else if let Some(path) = files.get(&position) {
                copy_xattrs(&mut entry, &mut builder)?;
                match entry
                    .link_name()?
                    .filter(|_| header.entry_type().is_symlink())
                {
                    Some(target) => builder.append_link(&mut header, path, &target)?,
                    None => builder.append_data(&mut header, path, &mut entry)?,
                }
            }
        }
    }
    builder.finish()?;
    Ok(())
}

/// Give the next entry of `builder` the extended attributes of `entry`
/// (file capabilities, ACLs), which are PAX records too.
fn copy_xattrs<W: Write>(
    entry: &mut tar::Entry<impl Read>,
    builder: &mut tar::Builder<W>,
) -> Result<()> {
    let mut xattrs: Vec<(String, Vec<u8>)> = Vec::new();
    for record in entry.pax_extensions()?.into_iter().flatten() {
        let record = record?;
        if let Ok(key) = record.key()
            && key.starts_with("SCHILY.xattr.")
        {
            xattrs.push((key.to_owned(), record.value_bytes().to_owned()));
        }
    }
    if !xattrs.is_empty() {
        builder.append_pax_extensions(xattrs.iter().map(|(k, v)| (k.as_str(), v.as_slice())))?;
    }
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
        Link(&'a str, &'a str),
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
                E::Link(p, target) => {
                    h.set_entry_type(tar::EntryType::Link);
                    h.set_size(0);
                    b.append_link(&mut h, p, target).unwrap();
                }
            }
        }
        b.into_inner().unwrap()
    }

    fn merged(layers: Vec<Vec<u8>>) -> BTreeMap<String, String> {
        let mut out = Vec::new();
        merge(&MemLayers(layers), &mut out).unwrap();
        let mut archive = tar::Archive::new(std::io::Cursor::new(out));
        let mut files: BTreeMap<String, String> = BTreeMap::new();
        for e in archive.entries().unwrap() {
            let mut e = e.unwrap();
            let path = e.path().unwrap().to_string_lossy().into_owned();
            // A link must come after its target; it reads as its content.
            if e.header().entry_type().is_hard_link() {
                let target = e.link_name().unwrap().unwrap();
                let content = files[target.to_str().unwrap()].clone();
                files.insert(path, content);
                continue;
            }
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
    fn hard_links_keep_their_content() {
        use E::{File, Link};
        let base = || layer(&[File("a", "old"), Link("b", "a"), Link("c", "b")]);
        let content = |top: &[E]| {
            let files = merged(vec![base(), layer(top)]);
            let get = |p: &str| files.get(p).cloned().unwrap_or_else(|| "-".into());
            [get("a"), get("b"), get("c")]
        };
        assert_eq!(content(&[]), ["old", "old", "old"]);
        assert_eq!(content(&[File("a", "new")]), ["new", "old", "old"]);
        assert_eq!(content(&[File(".wh.a", "")]), ["-", "old", "old"]);
        assert_eq!(
            content(&[File("b", "new"), Link("a", "b")]),
            ["new", "new", "old"]
        );
        // A link to nothing is an error, not a broken image.
        let mut out = Vec::new();
        assert!(merge(&MemLayers(vec![layer(&[Link("x", "gone")])]), &mut out).is_err());
    }

    #[test]
    fn extended_attributes_are_kept() {
        let mut b = tar::Builder::new(Vec::new());
        let caps = [("SCHILY.xattr.security.capability", &b"\x01\0\xff"[..])];
        b.append_pax_extensions(caps).unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_size(4);
        let long = format!("{}/ping", "d".repeat(120));
        b.append_data(&mut h, &long, &b"ping"[..]).unwrap();
        let mut out = Vec::new();
        merge(&MemLayers(vec![b.into_inner().unwrap()]), &mut out).unwrap();
        let mut archive = tar::Archive::new(&out[..]);
        let mut entry = archive.entries().unwrap().next().unwrap().unwrap();
        assert_eq!(entry.path().unwrap().to_str(), Some(long.as_str()));
        let kept: Vec<_> = entry
            .pax_extensions()
            .unwrap()
            .unwrap()
            .map(|r| r.unwrap())
            .map(|r| (r.key().unwrap().to_owned(), r.value_bytes().to_owned()))
            .collect();
        assert_eq!(kept, [(caps[0].0.to_owned(), caps[0].1.to_owned())]);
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
