//! Clients nobody registered, such as Claude Code: they are identified by an
//! https URL, at which they publish their name and where they may be sent
//! back to (OAuth Client ID Metadata Documents). Such clients only get
//! tokens for [MCP](crate::mcp).
//!
//! The daemon fetches that URL, which a client chose. It only does for
//! someone signed in to the console, only from public addresses, and
//! without following redirects.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use serde::Deserialize;

use super::auth::lock;

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SIZE: usize = 64 << 10;
/// How long a document is used before it is fetched again.
const KEEP: Duration = Duration::from_mins(10);
const MAX_KEPT: usize = 64;

/// What a client says about itself.
#[derive(Debug, Clone, Deserialize)]
pub struct Metadata {
    client_id: String,
    pub client_name: String,
    redirect_uris: Vec<String>,
    /// Absent means `client_secret_basic`, which a client can't use here.
    token_endpoint_auth_method: Option<String>,
}

impl Metadata {
    /// Parse the document found at `client_id`.
    fn parse(client_id: &str, body: &[u8]) -> Result<Self> {
        let m: Self = serde_json::from_slice(body).context("not a client metadata document")?;
        ensure!(
            m.client_id == client_id,
            "the document is about another client, `{}`",
            m.client_id
        );
        ensure!(
            m.token_endpoint_auth_method.as_deref() == Some("none"),
            "the client isn't a public one (`token_endpoint_auth_method` isn't `none`)"
        );
        Ok(m)
    }

    /// Whether the client may be sent back to `uri`: exactly what it
    /// published, except that programs choose a free port on their own
    /// machine (RFC 8252, 7.3).
    pub fn allows_redirect(&self, uri: &str) -> bool {
        let Ok(asked) = Url::parse(uri) else {
            return false;
        };
        if asked.fragment().is_some() || !asked.username().is_empty() || asked.password().is_some()
        {
            return false;
        }
        match asked.scheme() {
            "https" => self.redirect_uris.iter().any(|r| r == uri),
            "http" if is_loopback(&asked) => {
                let portless = |mut u: Url| u.set_port(None).map(|()| u).ok();
                let asked = portless(asked);
                self.redirect_uris
                    .iter()
                    .filter_map(|r| Url::parse(r).ok())
                    .any(|r| portless(r) == asked)
            }
            _ => false,
        }
    }
}

fn is_loopback(u: &Url) -> bool {
    matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// A client id that is a URL to fetch: on a public site's name, and written
/// the one way it can be, as it is compared as text.
fn parse_id(id: &str) -> Result<Url> {
    let url = Url::parse(id).ok().filter(|u| u.scheme() == "https");
    let url = url.with_context(|| format!("unknown client `{id}`"))?;
    ensure!(
        url.as_str() == id
            && url.path() != "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.port().is_none()
            && url.domain().is_some(),
        "`{id}` is not a usable client id"
    );
    Ok(url)
}

/// Whether an address is on the public internet, rather than on the host's
/// networks or the tailnet.
fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 0
                || a >= 224
                // Carrier-grade NAT, and Tailscale.
                || (a == 100 && (64..128).contains(&b))
                || (a, b, c) == (192, 0, 0)
                || (a == 198 && (18..20).contains(&b)))
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            // Global unicast, without documentation, and without 6to4 and
            // Teredo, which stand for IPv4 addresses.
            (0x2000..0x4000).contains(&s[0])
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && (s[1] == 0xdb8 || s[1] == 0))
        }
    }
}

/// The metadata documents seen lately.
#[derive(Debug, Default)]
pub struct Clients(Mutex<HashMap<String, (Metadata, Instant)>>);

impl Clients {
    /// The document of the client called `id`.
    pub async fn get(&self, id: &str) -> Result<Metadata> {
        let url = parse_id(id)?;
        let kept = lock(&self.0).get(id).cloned();
        if let Some((m, at)) = kept
            && at.elapsed() < KEEP
        {
            return Ok(m);
        }
        let m = fetch(&url)
            .await
            .and_then(|b| Metadata::parse(id, &b))
            .with_context(|| format!("looking up the client at {id}"))?;
        let mut kept = lock(&self.0);
        kept.retain(|_, (_, at)| at.elapsed() < KEEP);
        if kept.len() < MAX_KEPT {
            kept.insert(id.to_owned(), (m.clone(), Instant::now()));
        }
        Ok(m)
    }
}

async fn fetch(url: &Url) -> Result<Vec<u8>> {
    let host = url.domain().context("no host")?;
    let mut addrs: Vec<SocketAddr> =
        tokio::time::timeout(TIMEOUT, tokio::net::lookup_host((host, 443)))
            .await
            .context("resolving its name took too long")?
            .context("resolving its name")?
            .filter(|a| is_public(a.ip()))
            .collect();
    if addrs.is_empty() {
        bail!("{host} is not on the public internet");
    }
    // The host may announce IPv6 that leads nowhere.
    addrs.sort_by_key(SocketAddr::is_ipv6);
    let client = reqwest::Client::builder()
        // To the addresses that were checked, whatever the name says next.
        .resolve_to_addrs(host, &addrs)
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT)
        .build()?;
    let mut resp = client
        .get(url.clone())
        .header("accept", "application/json")
        .send()
        .await?;
    ensure!(resp.status() == 200, "it answered {}", resp.status());
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        body.extend_from_slice(&chunk);
        ensure!(body.len() <= MAX_SIZE, "the document is too large");
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "https://claude.ai/oauth/claude-code-client-metadata";

    fn doc(id: &str, method: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "client_id": id,
            "client_name": "Claude Code",
            "redirect_uris": [
                "http://localhost/callback",
                "http://127.0.0.1/callback",
                "https://app.example.com/cb",
            ],
            "token_endpoint_auth_method": method,
        }))
        .unwrap()
    }

    #[test]
    fn documents_are_about_their_own_url() {
        assert!(Metadata::parse(ID, &doc(ID, "none")).is_ok());
        assert!(Metadata::parse(ID, &doc("https://evil.example/x", "none")).is_err());
        assert!(Metadata::parse(ID, &doc(ID, "client_secret_basic")).is_err());
        assert!(Metadata::parse(ID, b"<html>").is_err());
    }

    /// The model is `proofs/Ownlab/Clients.lean`.
    #[test]
    fn clients_are_trusted_as_the_model_says() {
        for line in include_str!("../../testdata/clients.txt").lines().skip(2) {
            let l: Vec<&str> = line.split(' ').collect();
            let got = if l[0] == "redirect" {
                let m = Metadata {
                    client_id: ID.into(),
                    client_name: String::new(),
                    redirect_uris: l[1].split(',').map(ToOwned::to_owned).collect(),
                    token_endpoint_auth_method: None,
                };
                m.allows_redirect(l[2])
            } else {
                is_public(l[1].parse().unwrap())
            };
            assert_eq!(got.to_string(), l[l.len() - 1], "{line}");
        }
    }

    #[test]
    fn redirects_are_the_published_ones() {
        let m = Metadata::parse(ID, &doc(ID, "none")).unwrap();
        for ok in [
            "http://localhost:3118/callback",
            "http://127.0.0.1:9/callback",
            "http://localhost/callback",
            "https://app.example.com/cb",
        ] {
            assert!(m.allows_redirect(ok), "{ok}");
        }
        for bad in [
            "http://localhost:3118/other",
            "http://localhost:3118/callback?x=1",
            "http://localhost:3118/callback#x",
            "http://user@localhost:3118/callback",
            "http://localhost.evil.example/callback",
            "http://[::1]:3118/callback",
            "https://localhost:3118/callback",
            "https://app.example.com:444/cb",
            "https://app.example.com/cb?x",
            "http://app.example.com/cb",
            "javascript:alert(1)",
            "",
        ] {
            assert!(!m.allows_redirect(bad), "{bad}");
        }
    }

    #[test]
    fn ids_are_plain_public_urls() {
        assert!(parse_id(ID).is_ok());
        for bad in [
            "ownlab",
            "http://claude.ai/x",
            "https://claude.ai",
            "https://claude.ai/",
            "https://claude.ai/a/../b",
            "https://Claude.ai/x",
            "https://claude.ai:8443/x",
            "https://me@claude.ai/x",
            "https://claude.ai/x?y",
            "https://claude.ai/x#y",
            "https://192.168.1.1/x",
            "https://[::1]/x",
        ] {
            assert!(parse_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_public_addresses() {
        for ok in ["1.1.1.1", "160.79.104.10", "2606:4700::1111"] {
            assert!(is_public(ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.100.100.100",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::ffff:10.0.0.1",
            "fd7a:115c:a1e0::53",
            "fe80::1",
            "2002:0a00:0001::",
        ] {
            assert!(!is_public(bad.parse().unwrap()), "{bad}");
        }
    }
}
