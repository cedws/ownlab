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
        // Whether it is one the daemon just gave.
        let mut new = false;
        if token.is_empty() {
            (token, new) = self.renew(&token).await?;
        }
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
            // It expired, or the daemon restarted and forgot it. So it may
            // have the one that another process got.
            if resp.status() == StatusCode::UNAUTHORIZED && !new {
                (token, new) = self.renew(&token).await?;
                continue;
            }
            return Ok(resp);
        }
    }

    /// Another access token, now that `stale` doesn't work, and whether the
    /// daemon just gave it.
    ///
    /// The model is `proofs/Ownlab/Renewal.lean`.
    async fn renew(&self, stale: &str) -> Result<(String, bool)> {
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
        let new = host.access_token == stale || !host.is_fresh();
        if new {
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
        Ok((token, new))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    /// A daemon with one sign-in, as `ownlab-daemon/src/web/oauth.rs` treats
    /// it: a refresh token works until the client is known to have the next.
    #[derive(Debug, Default)]
    struct Daemon {
        made: u32,
        refresh: String,
        previous: Option<String>,
        /// Access tokens, each with the refresh token it came with.
        access: Vec<(String, String)>,
        /// Don't let the next answer to a renewal arrive.
        lose: bool,
    }

    impl Daemon {
        fn renew(&mut self, token: &str) -> Option<String> {
            if token != self.refresh {
                if self.previous.as_deref() != Some(token) {
                    return None;
                }
                self.access.clear();
            }
            self.made += 1;
            self.previous = Some(token.to_owned());
            self.refresh = format!("r{}", self.made);
            let access = format!("a{}", self.made);
            self.access.push((access.clone(), self.refresh.clone()));
            Some(format!(
                r#"{{"access_token":"{access}","token_type":"Bearer","expires_in":3600,"refresh_token":"{}","scope":"write"}}"#,
                self.refresh
            ))
        }

        fn answer(&mut self, head: &str, body: &str) -> Option<(u16, String)> {
            if head.starts_with("POST /oauth/token ") {
                let token = body.split("refresh_token=").last().unwrap();
                let answer = self.renew(token);
                if std::mem::take(&mut self.lose) {
                    return None;
                }
                return Some(answer.map_or_else(
                    || (400, r#"{"error":"invalid_grant"}"#.to_owned()),
                    |a| (200, a),
                ));
            }
            let token = head.split("earer ").nth(1).unwrap().lines().next().unwrap();
            let Some((_, with)) = self.access.iter().find(|(a, _)| a == token) else {
                return Some((401, "{}".into()));
            };
            if *with == self.refresh {
                self.previous = None;
            }
            Some((200, "{}".into()))
        }
    }

    async fn serve(daemon: Arc<Mutex<Daemon>>, mut stream: TcpStream) {
        let mut got = String::new();
        let mut buf = [0; 4096];
        loop {
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            got.push_str(std::str::from_utf8(&buf[..n]).unwrap());
            let Some((head, body)) = got.split_once("\r\n\r\n") else {
                continue;
            };
            let length = head.lines().find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length: ")?
                    .parse()
                    .ok()
            });
            if body.len() < length.unwrap_or(0) {
                continue;
            }
            let answer = daemon.lock().unwrap().answer(head, body);
            if let Some((status, body)) = answer {
                let answer = format!(
                    "HTTP/1.1 {status} x\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            }
            return;
        }
    }

    /// Processes that share a sign-in. The model is `proofs/Ownlab/Renewal.lean`.
    #[tokio::test]
    async fn renews_as_the_model_says() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let daemon = Arc::new(Mutex::new(Daemon::default()));
        tokio::spawn({
            let daemon = daemon.clone();
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(serve(daemon.clone(), stream));
                }
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let hosts = Hosts::at(dir.path());
        let mut processes: Vec<Remote> = Vec::new();
        for (i, line) in include_str!("../testdata/renewal.txt")
            .lines()
            .enumerate()
            .skip(2)
        {
            let l: Vec<&str> = line.split(' ').collect();
            match l[0] {
                "new" => {
                    *daemon.lock().unwrap() = Daemon {
                        refresh: "r0".into(),
                        access: vec![("a0".into(), "r0".into())],
                        ..Daemon::default()
                    };
                    let tokens = serde_json::json!({
                        "access_token": "a0", "token_type": "Bearer", "expires_in": 3600,
                        "refresh_token": "r0", "scope": "write",
                    });
                    let host = Host::new(&url, serde_json::from_value(tokens).unwrap());
                    let mut file = crate::hosts::HostsFile::default();
                    file.hosts.insert("d".into(), host);
                    let lock = hosts.lock().await.unwrap();
                    hosts.save(&lock, &file).unwrap();
                    processes = (0..3)
                        .map(|_| Remote::new(hosts.clone(), "d").unwrap())
                        .collect();
                }
                // It forgets access tokens then.
                "restart" => daemon.lock().unwrap().access.clear(),
                // The token in the file is about to expire.
                "old" => {
                    let lock = hosts.lock().await.unwrap();
                    let mut file = hosts.load().unwrap();
                    file.hosts.get_mut("d").unwrap().expires_at = 0;
                    hosts.save(&lock, &file).unwrap();
                }
                "request" => {
                    let process = &processes[l[1].parse::<usize>().unwrap()];
                    daemon.lock().unwrap().lose = l[2] == "lost";
                    let resp = process.send(Method::GET, "/v1/info", None, None).await;
                    let ok = resp.is_ok_and(|r| r.status().is_success());
                    let daemon = daemon.lock().unwrap();
                    let got = format!("{} {}", if ok { "ok" } else { "failed" }, daemon.made);
                    assert_eq!(got, l[3..].join(" "), "line {}: {line}", i + 1);
                }
                other => panic!("{other}"),
            }
        }
    }
}
