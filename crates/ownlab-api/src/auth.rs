//! Who may do what over the API, and signing in to it from another machine.
//!
//! The daemon's unix socket needs no sign-in: whoever can open it is the
//! host's user. Over the tailnet, clients such as the CLI present an access
//! token, which they get with OAuth 2: the authorization code flow (with
//! PKCE) where there is a browser, and the device flow where there isn't.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::name::Name;

/// How much a client may do. Each level includes the ones before it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Look at everything but credentials and backups' contents.
    Read,
    /// Change projects and what is in them, and get into workloads.
    Write,
    /// Change the daemon itself: its settings, and who has access.
    Admin,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Admin => "admin",
        }
    }
}

impl std::fmt::Display for Level {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a client may do: a level, in every project or only some.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Scope {
    pub level: Level,
    /// Only these projects, and nothing that belongs to the host; every
    /// project if empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<Name>,
}

impl Scope {
    /// What the host's user, and the web console, may do.
    pub const ALL: Self = Self {
        level: Level::Admin,
        projects: Vec::new(),
    };

    pub fn in_project(&self, project: &Name) -> bool {
        self.projects.is_empty() || self.projects.contains(project)
    }

    /// Whether everything `self` allows, `other` does too.
    pub fn within(&self, other: &Self) -> bool {
        self.level <= other.level
            && (other.projects.is_empty()
                || (!self.projects.is_empty()
                    && self.projects.iter().all(|p| other.projects.contains(p))))
    }
}

/// As OAuth's `scope`: `write`, or `write project:shop project:blog`.
impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.level)?;
        for p in &self.projects {
            write!(f, " project:{p}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for Scope {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let mut level = None;
        let mut projects = Vec::new();
        for part in s.split_ascii_whitespace() {
            let l = match part {
                "read" => Level::Read,
                "write" => Level::Write,
                "admin" => Level::Admin,
                _ => {
                    let p = part
                        .strip_prefix("project:")
                        .ok_or_else(|| format!("unknown scope `{part}`"))?;
                    projects.push(p.parse().map_err(|e| format!("scope `{part}`: {e}"))?);
                    continue;
                }
            };
            level = level.max(Some(l));
        }
        let level = level.ok_or("the scope names no level: read, write, or admin")?;
        if level == Level::Admin && !projects.is_empty() {
            return Err("admin access can't be limited to projects".into());
        }
        projects.sort();
        projects.dedup();
        Ok(Self { level, projects })
    }
}

/// `GET /v1/whoami`: what the caller may do.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WhoAmI {
    /// The signed-in client's name; none on the daemon's socket and in the
    /// web console.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(flatten)]
    pub scope: Scope,
}

/// A client that was given access.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GrantView {
    pub id: String,
    /// What it called itself, e.g. `ownlab on laptop`.
    pub client: String,
    /// It can only use the MCP server.
    pub mcp: bool,
    #[serde(flatten)]
    pub scope: Scope,
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub created_at: OffsetDateTime,
    /// When it last renewed its access, which it does about hourly while it
    /// is used.
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub last_used: OffsetDateTime,
    /// When it has to sign in again unless it is used before.
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub expires_at: OffsetDateTime,
}

// ---------------------------------------------------------------------------
// OAuth
// ---------------------------------------------------------------------------

/// The CLI's OAuth client id. Clients aren't registered or verified: people
/// approve what a request says it is.
pub const CLIENT_ID: &str = "ownlab-cli";
pub const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Answer of `POST /oauth/token` (RFC 6749, 5.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    /// Seconds.
    pub expires_in: u64,
    pub refresh_token: String,
    /// What was approved, which can be less than what was asked for.
    pub scope: String,
}

/// Answer of `POST /oauth/device_authorization` (RFC 8628, 3.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    /// Seconds.
    pub expires_in: u64,
    /// Seconds to wait between polls.
    pub interval: u64,
}

/// Error of the OAuth endpoints (RFC 6749, 5.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthError {
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_round_trip() {
        for s in ["read", "write", "admin", "write project:blog project:shop"] {
            assert_eq!(s.parse::<Scope>().unwrap().to_string(), s);
        }
        assert_eq!("read write".parse::<Scope>().unwrap().level, Level::Write);
        for bad in [
            "",
            "project:shop",
            "root",
            "read project:Shop",
            "admin project:a",
        ] {
            assert!(bad.parse::<Scope>().is_err(), "{bad}");
        }
    }

    #[test]
    fn scopes_compare() {
        let within = |a: &str, b: &str| {
            a.parse::<Scope>()
                .unwrap()
                .within(&b.parse::<Scope>().unwrap())
        };
        assert!(within("read", "write"));
        assert!(!within("write", "read"));
        assert!(within("read project:a", "read"));
        assert!(within("read project:a", "write project:a project:b"));
        // Every project is more than some.
        assert!(!within("read", "read project:a"));
        assert!(!within("read project:c", "read project:a"));
    }
}
