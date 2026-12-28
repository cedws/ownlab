//! Sizes in JSON and TOML, written exactly.
//!
//! [`ByteSize`]'s own `Serialize` rounds to one decimal (`1500MB` becomes
//! `1.4 GiB`), so a spec that is read, edited, and sent back would change
//! in fields nobody touched. Use as `#[serde(with = "crate::size")]`, or
//! `crate::size::option`.

use bytesize::ByteSize;
use serde::{Deserialize, Deserializer, Serializer};

/// A size, as the schema of the fields written like this.
#[derive(Debug, schemars::JsonSchema)]
#[schemars(with = "String", example = "512MiB")]
#[allow(dead_code)] // only its schema is used
pub struct Size(String);

/// `size` in the largest unit that holds it exactly: `512MiB`, `1500MB`.
pub fn exact(size: ByteSize) -> String {
    const UNITS: [(&str, u64); 8] = [
        ("TiB", 1 << 40),
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
        ("TB", 1_000_000_000_000),
        ("GB", 1_000_000_000),
        ("MB", 1_000_000),
        ("KB", 1_000),
    ];
    let n = size.as_u64();
    // The shortest number wins, and the first (binary) unit among equals:
    // 1500MB is also 1464843.75 KiB, but 1024000 bytes is 1000KiB.
    UNITS
        .iter()
        .filter(|(_, unit)| n != 0 && n.is_multiple_of(*unit))
        .min_by_key(|(_, unit)| n / unit)
        .map_or_else(
            || format!("{n}B"),
            |(name, unit)| format!("{}{name}", n / unit),
        )
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
pub fn serialize<S: Serializer>(size: &ByteSize, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&exact(*size))
}

pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<ByteSize, D::Error> {
    ByteSize::deserialize(d)
}

pub mod option {
    use super::{ByteSize, Deserialize, Deserializer, Serializer};

    #[allow(clippy::ref_option)] // serde's signature
    pub fn serialize<S: Serializer>(size: &Option<ByteSize>, s: S) -> Result<S::Ok, S::Error> {
        match size {
            Some(size) => super::serialize(size, s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ByteSize>, D::Error> {
        Option::deserialize(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_exact() {
        for (written, exactly) in [
            ("512MiB", "512MiB"),
            ("1.5GiB", "1536MiB"),
            ("1500MB", "1500MB"),
            ("10GB", "10GB"),
            ("1024", "1KiB"),
            ("1000003", "1000003B"),
            ("0", "0B"),
        ] {
            let size: ByteSize = written.parse().unwrap();
            assert_eq!(exact(size), exactly);
            assert_eq!(exactly.parse::<ByteSize>().unwrap(), size);
        }
    }

    /// Against the model in `proofs/Ownlab/Small.lean`.
    #[test]
    fn exact_sizes_match_the_model() {
        for line in include_str!("../testdata/size.txt").lines().skip(2) {
            let (bytes, expected) = line.split_once(" = ").unwrap();
            let size = ByteSize::b(bytes.parse().unwrap());
            assert_eq!(exact(size), expected);
            assert_eq!(expected.parse::<ByteSize>().unwrap(), size);
        }
    }
}
