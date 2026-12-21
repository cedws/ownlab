//! A daemon on another machine, over HTTPS, with an access token that is
//! renewed as needed.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use http::{Method, StatusCode, header};
use ownlab_api::auth::{CLIENT_ID, OAuthError, TokenResponse};
use serde::Serialize;

use crate::hosts::{Host, Hosts};

/// For everything that isn't a stream.
const TIMEOUT: Duration = Duration::from_secs(30);

pub struct Remote {
    http: reqwest::Client,
    hosts: Hosts,
    name: String,
    url: String,
    token: Mutex<String>,
}

impl std::fmt::Debug for Remote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Remote")
            .field("name", &self.name)
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

/// An HTTP client for daemons. HTTP/1.1, as upgrades need; it follows no
/// redirects, which could take a token elsewhere.
pub(crate) fn http() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("ownlab/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

/// Call an OAuth endpoint, whose errors come as [`OAuthError`].
pub(crate) async fn oauth<T: serde::de::DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    path: &str,
    form: &impl Serialize,
) -> Result<Result<T, OAuthError>> {
    let resp = http
        .post(format!("{url}{path}"))
        .timeout(TIMEOUT)
        .form(form)
        .send()
        .await
        .map_err(|e| unreachable(url, e))?;
    let status = resp.status();
    let body = resp.bytes().await?;
    if status.is_success() {
        return Ok(Ok(
            serde_json::from_slice(&body).context("decoding the answer")?
        ));
    }
    match serde_json::from_slice::<OAuthError>(&body) {
        Ok(e) if status == StatusCode::BAD_REQUEST => Ok(Err(e)),
        Ok(e) => bail!("{url}: {}", e.error),
        Err(_) => {
            bail!("{url} doesn't look like an ownlab console with sign-in for clients ({status})")
        }
    }
}

fn unreachable(url: &str, e: reqwest::Error) -> anyhow::Error {
    anyhow::Error::from(e.without_url()).context(format!(
        "cannot reach {url} (is this machine on its tailnet?)"
    ))
}

impl Remote {
    pub fn new(hosts: Hosts, name: &str) -> Result<Self> {
        let host = hosts
            .load()?
            .hosts
            .remove(name)
            .with_context(|| format!("not signed in to `{name}`; see `ownlab login --help`"))?;
        Ok(Self {
            http: http()?,
            hosts,
            name: name.to_owned(),
            url: host.url.clone(),
            token: Mutex::new(if host.is_fresh() {
                host.access_token
            } else {
                String::new()
            }),
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    fn token(&self) -> String {
        self.token
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        upgrade: Option<&str>,
    ) -> Result<reqwest::Response> {
        let mut token = self.token();
        if token.is_empty() {
            token = self.renew(&token).await?;
        }
        let mut renewed = false;
        loop {
            let mut req = self
                .http
                .request(method.clone(), format!("{}/api{path}", self.url))
                .bearer_auth(&token);
            if let Some(b) = &body {
                req = req
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(b.clone());
            }
            if let Some(protocol) = upgrade {
                req = req
                    .header(header::CONNECTION, "upgrade")
                    .header(header::UPGRADE, protocol);
            }
            let resp = req.send().await.map_err(|e| unreachable(&self.url, e))?;
            // It expired, or the daemon restarted and forgot it.
            if resp.status() == StatusCode::UNAUTHORIZED && !renewed {
                token = self.renew(&token).await?;
                renewed = true;
                continue;
            }
            return Ok(resp);
        }
    }

    /// A new access token, now that `stale` doesn't work.
    async fn renew(&self, stale: &str) -> Result<String> {
        let lock = self.hosts.lock().await?;
        let mut file = self.hosts.load()?;
        let sign_in = || {
            format!(
                "sign in again: ownlab login {} --as {}",
                self.url, self.name
            )
        };
        let Some(host) = file.hosts.get(&self.name).filter(|h| h.url == self.url) else {
            bail!("signed out of `{}`; {}", self.name, sign_in());
        };
        // Another process may have been first.
        if host.access_token == stale || !host.is_fresh() {
            let form = [
                ("grant_type", "refresh_token"),
                ("client_id", CLIENT_ID),
                ("refresh_token", &host.refresh_token),
            ];
            let tokens: TokenResponse =
                match oauth(&self.http, &self.url, "/oauth/token", &form).await? {
                    Ok(t) => t,
                    Err(e) if e.error == "invalid_grant" => {
                        bail!("access to {} ended; {}", self.url, sign_in())
                    }
                    Err(e) => bail!(
                        "renewing access to {}: {}",
                        self.url,
                        e.error_description.unwrap_or(e.error)
                    ),
                };
            // Saved before it is used: the old one stops working then.
            let host = Host::new(&self.url, tokens);
            file.hosts.insert(self.name.clone(), host);
            self.hosts.save(&lock, &file)?;
        }
        let token = file.hosts[&self.name].access_token.clone();
        self.token
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone_from(&token);
        Ok(token)
    }
}
