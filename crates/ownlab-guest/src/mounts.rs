//! Where volumes are mounted, before the container's root is the root: paths
//! lead through the image's links, which the kernel would follow from the
//! initramfs's root, and a volume may lie in another.
//!
//! The model is `proofs/Ownlab/Mountpoints.lean`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// As many as the kernel follows.
const MAX_LINKS: u32 = 40;

/// Where `path` leads in the root filesystem at `root`, as seen in there:
/// relative to it, and without links.
pub fn resolve(root: &Path, path: &str) -> Result<PathBuf> {
    let split = |p: &str| -> Vec<String> { p.split('/').rev().map(str::to_owned).collect() };
    let mut todo = split(path);
    let mut out = PathBuf::new();
    let mut links = 0;
    while let Some(part) = todo.pop() {
        match part.as_str() {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            _ => {
                let next = out.join(&part);
                // An error: it isn't a link, or isn't there.
                let Ok(to) = std::fs::read_link(root.join(&next)) else {
                    out = next;
                    continue;
                };
                links += 1;
                if links > MAX_LINKS {
                    bail!("too many links in {path}");
                }
                if to.is_absolute() {
                    out = PathBuf::new();
                }
                let to = to.to_str().context("a link isn't UTF-8")?;
                todo.extend(split(to));
            }
        }
    }
    Ok(out)
}

/// Which of `paths` goes where (relative to `root`), in the order to mount
/// them in: none hides another.
pub fn places(root: &Path, paths: &[&str]) -> Result<Vec<(usize, PathBuf)>> {
    let mut out: Vec<(usize, PathBuf)> = Vec::new();
    for (i, path) in paths.iter().enumerate() {
        let to = resolve(root, path)?;
        if to.as_os_str().is_empty() {
            bail!("a volume can't be mounted on `{path}`, which is the root");
        }
        if let Some((other, _)) = out.iter().find(|(_, p)| *p == to) {
            bail!("`{}` and `{path}` are the same directory", paths[*other]);
        }
        out.push((i, to));
    }
    out.sort_by_key(|(_, p)| p.components().count());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volumes_go_where_the_model_says() {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        for line in include_str!("../testdata/mountpoints.txt").lines().skip(2) {
            let (case, want) = line.split_once(" = ").unwrap();
            let (links, paths) = case.split_once(' ').unwrap();
            let root = std::env::temp_dir().join(format!(
                "ownlab-mounts-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir(&root).unwrap();
            for link in links.split(',').filter(|l| *l != "none") {
                let (at, to) = link.split_once('>').unwrap();
                let at = root.join(at);
                std::fs::create_dir_all(at.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(to, at).unwrap();
            }
            let paths: Vec<&str> = paths.split(',').collect();
            let got = places(&root, &paths).map_or("refused".to_owned(), |l| {
                let l: Vec<String> = l
                    .iter()
                    .map(|(i, p)| format!("{i}:{}", p.display()))
                    .collect();
                l.join(",")
            });
            std::fs::remove_dir_all(&root).unwrap();
            assert_eq!(got, want, "{line}");
        }
    }
}
