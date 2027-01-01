//! Signing in to a daemon on another machine: through a browser here
//! ([`Browser`]), or through one anywhere else ([`Device`]).

use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ownlab_api::auth::{
    CLIENT_ID, DEVICE_GRANT, DeviceAuthorization, OAuthError, Scope, TokenResponse,
};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::remote::{http, oauth};

/// How long to wait for someone to approve.
const PATIENCE: Duration = Duration::from_mins(10);

/// What to ask for.
#[derive(Debug, Clone)]
pub struct Request {
    /// The console's origin (see [`crate::hosts::normalize_url`]).
    pub url: String,
    /// What to be called in the console.
    pub client: String,
    pub scope: Scope,
}

fn random() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the OS random number generator works");
    URL_SAFE_NO_PAD.encode(b)
}

fn explain(e: OAuthError) -> anyhow::Error {
    match e.error.as_str() {
        "access_denied" => anyhow::anyhow!("the sign-in was refused in the console"),
        "expired_token" => anyhow::anyhow!("nobody approved the sign-in in time; try again"),
        _ => anyhow::anyhow!("sign-in failed: {}", e.error_description.unwrap_or(e.error)),
    }
}

/// A sign-in through a browser on this machine, which comes back to a
/// loopback address with a code.
#[derive(Debug)]
pub struct Browser {
    request: Request,
    listener: TcpListener,
    redirect_uri: String,
    verifier: String,
    state: String,
}

impl Browser {
    pub async fn start(request: Request) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .context("listening for the browser")?;
        let port = listener.local_addr()?.port();
        Ok(Self {
            request,
            listener,
            redirect_uri: format!("http://127.0.0.1:{port}/callback"),
            verifier: random(),
            state: random(),
        })
    }

    /// The page to open.
    pub fn page(&self) -> String {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(self.verifier.as_bytes()));
        let query: Vec<String> = [
            ("response_type", "code"),
            ("client_id", CLIENT_ID),
            ("client_name", &self.request.client),
            ("redirect_uri", &self.redirect_uri),
            ("scope", &self.request.scope.to_string()),
            ("state", &self.state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]
        .iter()
        .map(|(k, v)| format!("{k}={}", crate::utf8_percent_encode(v, crate::QUERY)))
        .collect();
        format!("{}/authorize?{}", self.request.url, query.join("&"))
    }

    /// Wait for the browser to come back, and get the tokens.
    pub async fn finish(self) -> Result<TokenResponse> {
        let code = tokio::time::timeout(PATIENCE, self.code())
            .await
            .context("nobody approved the sign-in in time; try again")??;
        let form = [
            ("grant_type", "authorization_code"),
            ("client_id", CLIENT_ID),
            ("code", &code),
            ("code_verifier", &self.verifier),
            ("redirect_uri", &self.redirect_uri),
        ];
        oauth(&http()?, &self.request.url, "/oauth/token", &form)
            .await?
            .map_err(explain)
    }

    async fn code(&self) -> Result<String> {
        loop {
            let (stream, _) = self.listener.accept().await?;
            // One at a time, but none can hold up the others for long:
            // browsers open connections they don't use.
            let answer = tokio::time::timeout(Duration::from_secs(5), self.answer(stream)).await;
            if let Ok(Ok(Some(code))) = answer {
                return code;
            }
        }
    }

    /// Answer the browser. `None` if this wasn't it coming back.
    async fn answer(&self, stream: TcpStream) -> Result<Option<Result<String>>> {
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        // Enough for the request line; the rest doesn't matter.
        tokio::io::AsyncReadExt::take(&mut stream, 8192)
            .read_line(&mut line)
            .await?;
        let result = self.callback(&line);
        let (status, title, text) = match &result {
            None => ("404 Not Found", "Not found", "There is nothing here."),
            Some(Ok(_)) => (
                "200 OK",
                "Signed in",
                "You can close this page and go back to the terminal.",
            ),
            Some(Err(_)) => (
                "200 OK",
                "Not signed in",
                "Access wasn't given. You can close this page.",
            ),
        };
        let page = format!(
            "<!doctype html><meta charset=utf-8><title>ownlab: {title}</title>\
             <style>body{{background:#090d0e;color:#e6eceb;font:15px system-ui;display:grid;\
             place-content:center;height:100vh;margin:0;text-align:center}}\
             p{{color:#8b9896}}</style><h1>{title}</h1><p>{text}</p>"
        );
        // The code is in this page's address: it stays out of caches and
        // of other pages' sight.
        let head = format!(
            "HTTP/1.1 {status}\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\
             cache-control: no-store\r\nreferrer-policy: no-referrer\r\nconnection: close\r\n\r\n",
            page.len()
        );
        // Whether or not the browser reads it, the code is here.
        let _ = stream.write_all((head + &page).as_bytes()).await;
        let _ = stream.shutdown().await;
        Ok(result)
    }

    /// The code in `GET /callback?code=...&state=... HTTP/1.1`.
    fn callback(&self, request_line: &str) -> Option<Result<String>> {
        let target = request_line.strip_prefix("GET ")?.split(' ').next()?;
        let url = reqwest::Url::parse(&format!("http://127.0.0.1{target}")).ok()?;
        if url.path() != "/callback" {
            return None;
        }
        let get = |k: &str| {
            url.query_pairs()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.into_owned())
        };
        // Not from the page this sign-in opened, or for another daemon.
        if get("state").as_ref() != Some(&self.state)
            || get("iss").as_ref() != Some(&self.request.url)
        {
            return None;
        }
        Some(match get("code") {
            Some(code) => Ok(code),
            None => Err(explain(OAuthError {
                error: get("error").unwrap_or_else(|| "no code came back".into()),
                error_description: None,
            })),
        })
    }
}

/// A sign-in approved on another machine, by typing a code there.
#[derive(Debug)]
pub struct Device {
    request: Request,
    http: reqwest::Client,
    authorization: DeviceAuthorization,
}

impl Device {
    pub async fn start(request: Request) -> Result<Self> {
        let http = http()?;
        let form = [
            ("client_id", CLIENT_ID),
            ("client_name", &request.client),
            ("scope", &request.scope.to_string()),
        ];
        let authorization = oauth(&http, &request.url, "/oauth/device_authorization", &form)
            .await?
            .map_err(explain)?;
        Ok(Self {
            request,
            http,
            authorization,
        })
    }

    /// The page to open, the code it asks for, and the page with the code
    /// filled in.
    pub fn show(&self) -> (&str, &str, &str) {
        let a = &self.authorization;
        (
            &a.verification_uri,
            &a.user_code,
            &a.verification_uri_complete,
        )
    }

    /// Wait for someone to approve, and get the tokens.
    pub async fn finish(self) -> Result<TokenResponse> {
        let mut interval = Duration::from_secs(self.authorization.interval.clamp(1, 60));
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(self.authorization.expires_in).min(PATIENCE);
        let form = [
            ("grant_type", DEVICE_GRANT),
            ("client_id", CLIENT_ID),
            ("device_code", &self.authorization.device_code),
        ];
        let mut failures = 0;
        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(interval).await;
            match oauth(&self.http, &self.request.url, "/oauth/token", &form).await {
                Ok(Ok(tokens)) => return Ok(tokens),
                Ok(Err(e)) if e.error == "authorization_pending" => failures = 0,
                Ok(Err(e)) if e.error == "slow_down" => interval += Duration::from_secs(5),
                Ok(Err(e)) => return Err(explain(e)),
                // A dropped connection isn't the end of it.
                Err(_) if failures < 5 => failures += 1,
                Err(e) => return Err(e),
            }
        }
        bail!("nobody approved the sign-in in time; try again")
    }
}

/// End the access behind a refresh token.
pub async fn sign_out(url: &str, refresh_token: &str) -> Result<()> {
    let resp = http()?
        .post(format!("{url}/oauth/revoke"))
        .timeout(Duration::from_secs(10))
        .form(&[("token", refresh_token)])
        .send()
        .await
        .map_err(reqwest::Error::without_url)?;
    if !resp.status().is_success() {
        bail!("{url} answered {}", resp.status());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;

    async fn browser() -> Browser {
        Browser::start(Request {
            url: "https://ownlab.tail1.ts.net".into(),
            client: "test & co".into(),
            scope: "write project:shop".parse().unwrap(),
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn the_page_asks_for_what_was_wanted() {
        let b = browser().await;
        let url = reqwest::Url::parse(&b.page()).unwrap();
        let get = |k: &str| {
            url.query_pairs()
                .find(|(n, _)| n == k)
                .unwrap()
                .1
                .into_owned()
        };
        assert_eq!(url.path(), "/authorize");
        assert_eq!(get("client_name"), "test & co");
        assert_eq!(get("scope"), "write project:shop");
        assert_eq!(get("redirect_uri"), b.redirect_uri);
        assert_eq!(get("code_challenge").len(), 43);
        assert!(!b.page().contains(&b.verifier));
    }

    #[tokio::test]
    async fn only_this_sign_in_comes_back() {
        let b = browser().await;
        let iss = "https%3A%2F%2Fownlab.tail1.ts.net";
        let get = |q: &str| b.callback(&format!("GET /callback?{q} HTTP/1.1\r\n"));
        let state = &b.state;
        assert_eq!(
            get(&format!("code=c&state={state}&iss={iss}"))
                .unwrap()
                .unwrap(),
            "c"
        );
        assert!(
            get(&format!("error=access_denied&state={state}&iss={iss}"))
                .unwrap()
                .is_err()
        );
        assert!(get(&format!("code=c&state=x&iss={iss}")).is_none());
        assert!(get(&format!("code=c&state={state}&iss=https%3A%2F%2Fevil")).is_none());
        assert!(get("code=c").is_none());
        assert!(b.callback("GET /favicon.ico HTTP/1.1").is_none());
        assert!(b.callback("").is_none());
    }

    #[tokio::test]
    async fn the_browser_gets_an_answer() {
        let b = browser().await;
        let addr = b.listener.local_addr().unwrap();
        let request = format!(
            "GET /callback?code=c&state={}&iss=https%3A%2F%2Fownlab.tail1.ts.net HTTP/1.1\r\n\r\n",
            b.state
        );
        let visit = async {
            // One that isn't it comes first.
            let mut other = TcpStream::connect(addr).await.unwrap();
            other
                .write_all(b"GET /favicon.ico HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(request.as_bytes()).await.unwrap();
            let mut page = String::new();
            let _ = s.read_to_string(&mut page).await;
            page
        };
        let (code, page) = tokio::join!(b.code(), visit);
        assert_eq!(code.unwrap(), "c");
        assert!(page.starts_with("HTTP/1.1 200") && page.contains("Signed in"));
    }

    /// The model is `proofs/Ownlab/Client.lean`.
    #[tokio::test]
    async fn answers_are_taken_as_the_model_says() {
        let mut b = browser().await;
        b.state = "mine".into();
        b.request.url = "https://us".into();
        for line in include_str!("../testdata/callbacks.txt").lines().skip(2) {
            let w: Vec<&str> = line.split(';').collect();
            let query: Vec<String> = (w[1].split(',').filter(|p| *p != "none"))
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap();
                    format!("{k}={}", crate::utf8_percent_encode(v, crate::QUERY))
                })
                .collect();
            let request = format!("GET {}?{} HTTP/1.1\r\n", w[0], query.join("&"));
            let answer = match b.callback(&request) {
                None => "nothing".to_owned(),
                Some(Ok(code)) => format!("code:{code}"),
                Some(Err(_)) => "refused".to_owned(),
            };
            assert_eq!(answer, w[2], "{line}");
        }
    }
}
