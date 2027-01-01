//! The daemons this user signed in to, and the tokens for them:
//! `hosts.json` in ownlab's configuration directory, readable only by the
//! user.
//!
//! Several processes share it (a CLI, agents' MCP servers), and a refresh
//! token works once: whoever renews one holds the [lock](Hosts::lock).

use std::collections::BTreeMap;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use ownlab_api::auth::TokenResponse;
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};

/// How long to wait for another process to renew a token.
const LOCK_WAIT: Duration = Duration::from_secs(40);

/// Where the hosts are kept.
#[derive(Debug, Clone)]
pub struct Hosts {
    dir: PathBuf,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostsFile {
    /// The one commands go to unless told otherwise; this machine's socket
    /// if none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
    #[serde(default)]
    pub hosts: BTreeMap<String, Host>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Host {
    /// `https://name[:port]`.
    pub url: String,
    pub scope: String,
    pub access_token: String,
    /// Unix time.
    pub expires_at: u64,
    pub refresh_token: String,
}

/// Without the tokens.
impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host")
            .field("url", &self.url)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

impl Host {
    pub fn new(url: &str, t: TokenResponse) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self {
            url: url.to_owned(),
            scope: t.scope,
            access_token: t.access_token,
            expires_at: now.as_secs() + t.expires_in,
            refresh_token: t.refresh_token,
        }
    }

    /// Whether the access token is good for a little longer.
    pub(crate) fn is_fresh(&self) -> bool {
        SystemTime::now() + Duration::from_secs(30)
            < UNIX_EPOCH + Duration::from_secs(self.expires_at)
    }
}

/// Held while tokens are renewed or the file is changed.
#[derive(Debug)]
pub struct Locked {
    _file: std::fs::File,
}

impl Hosts {
    /// In `$XDG_CONFIG_HOME/ownlab`, or `~/.config/ownlab`.
    pub fn open() -> Result<Self> {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".config")))
            .context("neither $XDG_CONFIG_HOME nor $HOME is set")?;
        Ok(Self {
            dir: config.join("ownlab"),
        })
    }

    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn file(&self) -> PathBuf {
        self.dir.join("hosts.json")
    }

    pub fn load(&self) -> Result<HostsFile> {
        let path = self.file();
        match std::fs::read(&path) {
            Ok(b) => {
                serde_json::from_slice(&b).with_context(|| format!("reading {}", path.display()))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(HostsFile::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub async fn lock(&self) -> Result<Locked> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        let path = self.dir.join("hosts.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        let started = std::time::Instant::now();
        loop {
            match flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Locked { _file: file }),
                Err(rustix::io::Errno::WOULDBLOCK) if started.elapsed() < LOCK_WAIT => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => return Err(e).with_context(|| format!("locking {}", path.display())),
            }
        }
    }

    /// Write the file whole, or not at all.
    pub fn save(&self, _: &Locked, hosts: &HostsFile) -> Result<()> {
        let path = self.file();
        // Temporary files are only readable by the user.
        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir)
            .with_context(|| format!("writing in {}", self.dir.display()))?;
        tmp.write_all(&serde_json::to_vec_pretty(hosts)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&path)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

/// A host's address as `https://name[:port]`, from what someone typed or
/// pasted: `ownlab.tail1234.ts.net`, or the URL of any page of the console.
pub fn normalize_url(s: &str) -> Result<String> {
    let s = s.trim();
    // There may be another one in its query.
    let is_scheme = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    };
    let full = if s
        .split_once("://")
        .is_some_and(|(scheme, _)| is_scheme(scheme))
    {
        s.to_owned()
    } else {
        format!("https://{s}")
    };
    let url = reqwest::Url::parse(&full).with_context(|| format!("`{s}` is not a URL"))?;
    let host = url
        .host_str()
        .with_context(|| format!("`{s}` names no host"))?;
    // Tokens must not cross a network in the clear.
    let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    if url.scheme() != "https" && !(url.scheme() == "http" && local) {
        bail!("`{s}`: the console is served over https://");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("`{s}`: a URL with a user name or password isn't supported");
    }
    Ok(url.origin().ascii_serialization())
}

/// What to call a host unless told: the first part of its name.
pub fn default_name(url: &str) -> String {
    let host = url.split("://").last().unwrap_or(url);
    if let Some((v6, _)) = host.strip_prefix('[').and_then(|h| h.split_once(']')) {
        return v6.to_owned();
    }
    let host = host.split(':').next().unwrap_or(host);
    if host.starts_with(|c: char| c.is_ascii_digit()) {
        return host.to_owned();
    }
    host.split('.').next().unwrap_or(host).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn urls() {
        for (typed, url) in [
            ("ownlab.tail1.ts.net", "https://ownlab.tail1.ts.net"),
            (
                "https://ownlab.tail1.ts.net/p/x?y",
                "https://ownlab.tail1.ts.net",
            ),
            (
                "Ownlab.tail1.ts.net:8443/",
                "https://ownlab.tail1.ts.net:8443",
            ),
            ("http://127.0.0.1:5080", "http://127.0.0.1:5080"),
        ] {
            assert_eq!(normalize_url(typed).unwrap(), url);
        }
        for bad in [
            "",
            "http://ownlab.tail1.ts.net",
            "https://me:pw@host",
            "ftp://host",
        ] {
            assert!(normalize_url(bad).is_err(), "{bad}");
        }
        assert_eq!(default_name("https://ownlab.tail1.ts.net:8443"), "ownlab");
        assert_eq!(default_name("http://127.0.0.1:5080"), "127.0.0.1");
        assert_eq!(default_name("http://[::1]:5080"), "::1");
    }

    #[tokio::test]
    async fn the_file_is_private_and_the_lock_excludes() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = Hosts::at(dir.path().join("ownlab"));
        assert!(hosts.load().unwrap().hosts.is_empty());
        let lock = hosts.lock().await.unwrap();
        let file = HostsFile {
            current: Some("a".into()),
            ..HostsFile::default()
        };
        hosts.save(&lock, &file).unwrap();
        assert_eq!(hosts.load().unwrap().current.as_deref(), Some("a"));
        let mode = std::fs::metadata(hosts.file())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let second = tokio::time::timeout(Duration::from_millis(150), hosts.lock());
        assert!(second.await.is_err());
        drop(lock);
        hosts.lock().await.unwrap();
    }

    /// The model is `proofs/Ownlab/Edges.lean`.
    #[test]
    fn addresses_are_used_as_the_model_says() {
        let vectors = include_str!("../testdata/addresses.txt");
        for line in vectors.lines().skip(2) {
            let (typed, want) = line.split_once(' ').unwrap();
            let got = normalize_url(typed).unwrap_or_else(|_| "refused".into());
            assert_eq!(got, want, "{line}");
        }
    }
}
