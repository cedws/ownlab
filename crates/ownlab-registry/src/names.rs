//! Repository names, tags, digests, and image references, validated as the
//! distribution spec defines them. Validation is also what keeps them safe
//! to use as relative paths: no component can be empty, `.`, `..`, or
//! start with `_` (the store's own directories).

use std::fmt;
use std::str::FromStr;

/// Longest repository name accepted.
const MAX_REPOSITORY: usize = 255;

/// Whether `s` is a repository name: `/`-separated components of lowercase
/// letters and digits, joined within a component by `.`, `_`, `__`, or
/// runs of `-`.
pub fn valid_repository(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_REPOSITORY && s.split('/').all(valid_component)
}

fn valid_component(c: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let bytes = c.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    if !alnum(first) || !alnum(last) {
        return false;
    }
    // Each run of separators must be `.`, `_`, `__`, or `-`+.
    let mut i = 0;
    while i < bytes.len() {
        if alnum(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !alnum(bytes[i]) {
            i += 1;
        }
        let sep = &c[start..i];
        let ok = sep == "." || sep == "_" || sep == "__" || sep.bytes().all(|b| b == b'-');
        if !ok {
            return false;
        }
    }
    true
}

/// Whether `s` is a tag: up to 128 of `[A-Za-z0-9_.-]`, not starting with
/// `.` or `-`.
pub fn valid_tag(s: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    s.len() <= 128
        && s.as_bytes()
            .first()
            .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
        && s.bytes().all(ok)
}

/// A `sha256:<hex>` content digest (the only algorithm this registry uses).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(String);

impl Digest {
    /// The 64 lowercase hex digits.
    pub fn hex(&self) -> &str {
        &self.0
    }

    pub fn of(data: &[u8]) -> Self {
        use sha2::Digest as _;
        Self(hex::encode(sha2::Sha256::digest(data)))
    }

    pub(crate) fn from_hasher(h: sha2::Sha256) -> Self {
        use sha2::Digest as _;
        Self(hex::encode(h.finalize()))
    }
}

impl FromStr for Digest {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex = s
            .strip_prefix("sha256:")
            .ok_or_else(|| format!("`{s}`: only sha256 digests are supported"))?;
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!("`{s}` is not a sha256 digest"));
        }
        Ok(Self(hex.to_owned()))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.0)
    }
}

/// A manifest reference: a tag or a digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reference {
    Tag(String),
    Digest(Digest),
}

impl FromStr for Reference {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.contains(':') {
            return s.parse().map(Self::Digest);
        }
        if valid_tag(s) {
            Ok(Self::Tag(s.to_owned()))
        } else {
            Err(format!("`{s}` is not a valid tag"))
        }
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tag(t) => f.write_str(t),
            Self::Digest(d) => d.fmt(f),
        }
    }
}

/// An image reference split into registry host, repository, and
/// reference: `host[:port]/repo[:tag][@digest]`. The host is `None` when
/// the first component doesn't look like one (as with `alpine` or
/// `library/alpine`, which mean Docker Hub). A reference with both a tag
/// and a digest is pinned by the digest.
pub fn split_image(image: &str) -> Option<(Option<&str>, &str, Reference)> {
    let (host, rest) = match image.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (Some(first), rest)
        }
        _ => (None, image),
    };
    let (rest, digest) = match rest.split_once('@') {
        Some((rest, d)) => (rest, Some(d.parse::<Digest>().ok()?)),
        None => (rest, None),
    };
    // A tag follows the last `:` after the last `/`.
    let (repo, tag) = match rest.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => (repo, Some(tag)),
        _ => (rest, None),
    };
    if !valid_repository(repo) || tag.is_some_and(|t| !valid_tag(t)) {
        return None;
    }
    let reference = match (digest, tag) {
        (Some(d), _) => Reference::Digest(d),
        (None, Some(t)) => Reference::Tag(t.to_owned()),
        (None, None) => Reference::Tag("latest".into()),
    };
    Some((host, repo, reference))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The model is `proofs/Ownlab/RepoNames.lean`.
    #[test]
    fn names_are_valid_as_the_model_says() {
        for line in include_str!("../testdata/names.txt").lines().skip(2) {
            let (name, valid) = line.rsplit_once(" = ").unwrap();
            let got = format!("{} {}", valid_repository(name), valid_tag(name));
            assert_eq!(got, valid, "{line}");
        }
    }

    #[test]
    fn repositories() {
        for ok in ["a", "app", "team/app", "a.b/c_d/e__f/g--h", "x1/2y"] {
            assert!(valid_repository(ok), "{ok}");
        }
        for bad in [
            "",
            "/",
            "a/",
            "/a",
            "a//b",
            "A",
            "a/../b",
            "..",
            ".",
            "_a",
            "a_",
            "a___b",
            "a._b",
            "a b",
            "a/_manifests",
        ] {
            assert!(!valid_repository(bad), "{bad}");
        }
        assert!(!valid_repository(&"a".repeat(256)));
    }

    #[test]
    fn tags_and_digests() {
        assert!(valid_tag("v1.2.3-rc_1"));
        assert!(valid_tag("_x"));
        for bad in ["", ".x", "-x", "a/b", "a:b", &"a".repeat(129)] {
            assert!(!valid_tag(bad), "{bad}");
        }
        let d = Digest::of(b"x");
        assert_eq!(d.to_string().parse::<Digest>().unwrap(), d);
        assert!("sha512:00".parse::<Digest>().is_err());
        assert!("sha256:ABC".parse::<Digest>().is_err());
        assert_eq!(
            "v1".parse::<Reference>().unwrap(),
            Reference::Tag("v1".into())
        );
        assert!(matches!(
            d.to_string().parse::<Reference>().unwrap(),
            Reference::Digest(_)
        ));
    }

    #[test]
    fn image_references() {
        let d = Digest::of(b"x");
        let tag = |t: &str| Reference::Tag(t.into());
        assert_eq!(
            split_image("localhost:5000/team/app:v1"),
            Some((Some("localhost:5000"), "team/app", tag("v1")))
        );
        assert_eq!(
            split_image("ownlab.tail1.ts.net/app"),
            Some((Some("ownlab.tail1.ts.net"), "app", tag("latest")))
        );
        assert_eq!(
            split_image("library/alpine:3"),
            Some((None, "library/alpine", tag("3")))
        );
        assert_eq!(
            split_image(&format!("registry.ownlab.internal/app:v1@{d}")),
            Some((
                Some("registry.ownlab.internal"),
                "app",
                Reference::Digest(d)
            ))
        );
        assert_eq!(split_image("localhost:5000/Bad"), None);
        assert_eq!(split_image("localhost:5000/app@sha256:nope"), None);
    }
}
