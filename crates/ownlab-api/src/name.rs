//! Resource names.
//!
//! Names show up in DNS (`<workload>.<project>.ownlab.internal`), file paths,
//! interface names, and JWT subjects. They are restricted to a DNS-label
//! compatible subset: lowercase ASCII letters, digits and `-`, starting with
//! a letter, not ending with `-`, at most 63 bytes.

use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A validated resource name.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(try_from = "String", into = "String")]
pub struct Name(String);

/// Why a string is not a valid [`Name`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidName {
    #[error("name must not be empty")]
    Empty,
    #[error("name `{0}` is longer than 63 bytes")]
    TooLong(String),
    #[error("name `{0}` must start with a lowercase letter")]
    BadStart(String),
    #[error("name `{0}` must not end with `-`")]
    BadEnd(String),
    #[error("name `{0}` may only contain lowercase letters, digits and `-`")]
    BadChar(String),
}

impl Name {
    pub const MAX_LEN: usize = 63;

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Name {
    type Err = InvalidName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let Some(first) = s.chars().next() else {
            return Err(InvalidName::Empty);
        };
        if s.len() > Self::MAX_LEN {
            return Err(InvalidName::TooLong(s.to_owned()));
        }
        if !first.is_ascii_lowercase() {
            return Err(InvalidName::BadStart(s.to_owned()));
        }
        if s.ends_with('-') {
            return Err(InvalidName::BadEnd(s.to_owned()));
        }
        if !s
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(InvalidName::BadChar(s.to_owned()));
        }
        Ok(Self(s.to_owned()))
    }
}

impl TryFrom<String> for Name {
    type Error = InvalidName;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Name> for String {
    fn from(n: Name) -> Self {
        n.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Name {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_names() {
        for n in ["a", "api", "db-1", "nightly-report"] {
            assert!(n.parse::<Name>().is_ok(), "{n}");
        }
    }

    #[test]
    fn invalid_names() {
        for n in ["", "1db", "-x", "x-", "Api", "a_b", "a.b", &"a".repeat(64)] {
            assert!(n.parse::<Name>().is_err(), "{n}");
        }
    }

    /// Against the model in `proofs/Ownlab/Small.lean`.
    #[test]
    fn valid_names_match_the_model() {
        for line in include_str!("../testdata/name.txt").lines().skip(2) {
            let (name, valid) = line.split_once(" = ").unwrap();
            assert_eq!(name.parse::<Name>().is_ok().to_string(), valid, "{name}");
        }
    }
}
