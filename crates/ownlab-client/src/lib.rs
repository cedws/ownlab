//! HTTP/1.1 over unix sockets, and a typed client for the ownlab daemon.
//!
//! The daemon listens on `ownlab.sock` in [`default_runtime_dir`]; cloud-hypervisor
//! exposes its API on a per-VM socket. Both are spoken through [`unix`].
//! A daemon on another machine is reached over HTTPS on the tailnet
//! ([`remote`]), once signed in to ([`login`]).

pub mod hosts;
pub mod login;
mod remote;
pub mod unix;

/// The daemon's runtime directory (sockets): `$XDG_RUNTIME_DIR/ownlab`, or
/// a per-user `ownlab-<uid>` in the temp dir when `XDG_RUNTIME_DIR` isn't
/// set. A fixed name in the shared temp dir could be created by another
/// user first.
pub fn default_runtime_dir() -> std::path::PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .map_or_else(
            || std::env::temp_dir().join(format!("ownlab-{}", rustix::process::getuid().as_raw())),
            |p| p.join("ownlab"),
        )
}

/// Where the daemon makes a workload's guest socket (`[[workload.sockets]]`)
/// available on the host.
pub fn forwarded_socket(project: &str, workload: &str, name: &str) -> std::path::PathBuf {
    default_runtime_dir()
        .join("sockets")
        .join(project)
        .join(workload)
        .join(format!("{name}.sock"))
}

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http::{Method, StatusCode};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use ownlab_api::api::ErrorBody;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};

pub use percent_encoding::utf8_percent_encode;

/// Characters escaped in query values.
pub const QUERY: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.');

/// A response's body, whichever way it came.
pub type Body = http_body_util::combinators::UnsyncBoxBody<Bytes, anyhow::Error>;

/// Both directions of an upgraded connection.
pub trait Io: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> Io for T {}

/// Handle to a daemon: over its unix socket on this machine, or over HTTPS
/// on a tailnet.
#[derive(Debug, Clone)]
pub struct Client(Transport);

#[derive(Clone)]
enum Transport {
    Socket(PathBuf),
    Remote(Arc<remote::Remote>),
    Within(Arc<dyn Fn() -> DuplexStream + Send + Sync>),
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socket(s) => f.debug_tuple("Socket").field(s).finish(),
            Self::Remote(r) => f.debug_tuple("Remote").field(r).finish(),
            Self::Within(_) => f.write_str("Within"),
        }
    }
}

/// Send a request to a daemon on this machine.
async fn send_here(
    transport: &Transport,
    req: http::Request<http_body_util::Full<Bytes>>,
) -> Result<hyper::Response<hyper::body::Incoming>> {
    match transport {
        Transport::Socket(socket) => unix::send(socket, req).await.with_context(|| {
            format!(
                "cannot reach the ownlab daemon at {} (is `ownlab daemon` running?)",
                socket.display()
            )
        }),
        Transport::Within(connect) => unix::send_on(connect(), req).await,
        Transport::Remote(_) => bail!("not on this machine"),
    }
}

impl Client {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self(Transport::Socket(socket.into()))
    }

    /// The daemon `name` of `hosts`, which was signed in to.
    pub fn remote(hosts: hosts::Hosts, name: &str) -> Result<Self> {
        let remote = remote::Remote::new(hosts, name)?;
        Ok(Self(Transport::Remote(Arc::new(remote))))
    }

    /// The daemon this runs in: `connect` makes a connection to its API.
    pub fn within(connect: impl Fn() -> DuplexStream + Send + Sync + 'static) -> Self {
        Self(Transport::Within(Arc::new(connect)))
    }

    /// The URL of a daemon that isn't reached over this machine's socket.
    pub fn remote_url(&self) -> Option<&str> {
        match &self.0 {
            Transport::Remote(r) => Some(r.url()),
            _ => None,
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<hyper::Response<Body>> {
        match &self.0 {
            Transport::Remote(r) => {
                let resp = r.send(method, path, body, None).await?;
                Ok(http::Response::from(resp)
                    .map(|b: reqwest::Body| b.map_err(anyhow::Error::from).boxed_unsync()))
            }
            here => {
                let resp = send_here(here, unix::json_request(method, path, body)?).await?;
                Ok(resp.map(|b| b.map_err(anyhow::Error::from).boxed_unsync()))
            }
        }
    }

    async fn json<T: DeserializeOwned>(resp: hyper::Response<Body>) -> Result<T> {
        let status = resp.status();
        let bytes = resp.into_body().collect().await?.to_bytes();
        check(status, &bytes)?;
        serde_json::from_slice(&bytes).context("decoding daemon response")
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        Self::json(self.send(Method::GET, path, None).await?).await
    }

    pub async fn post<B: Serialize, T: DeserializeOwned>(&self, path: &str, body: &B) -> Result<T> {
        Self::json(
            self.send(Method::POST, path, Some(serde_json::to_vec(body)?))
                .await?,
        )
        .await
    }

    pub async fn put<B: Serialize, T: DeserializeOwned>(&self, path: &str, body: &B) -> Result<T> {
        Self::json(
            self.send(Method::PUT, path, Some(serde_json::to_vec(body)?))
                .await?,
        )
        .await
    }

    pub async fn patch<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        Self::json(
            self.send(Method::PATCH, path, Some(serde_json::to_vec(body)?))
                .await?,
        )
        .await
    }

    pub async fn delete(&self, path: &str) -> Result<()> {
        self.unit(Method::DELETE, path, None).await
    }

    /// DELETE, decoding the response body.
    pub async fn delete_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        Self::json(self.send(Method::DELETE, path, None).await?).await
    }

    /// POST without a body, ignoring the response body.
    pub async fn post_no_content(&self, path: &str) -> Result<()> {
        self.unit(Method::POST, path, None).await
    }

    /// POST a JSON body, ignoring the response body.
    pub async fn post_unit<B: Serialize>(&self, path: &str, body: &B) -> Result<()> {
        self.unit(Method::POST, path, Some(serde_json::to_vec(body)?))
            .await
    }

    /// PUT a JSON body, ignoring the response body.
    pub async fn put_unit<B: Serialize>(&self, path: &str, body: &B) -> Result<()> {
        self.unit(Method::PUT, path, Some(serde_json::to_vec(body)?))
            .await
    }

    async fn unit(&self, method: Method, path: &str, body: Option<Vec<u8>>) -> Result<()> {
        let resp = self.send(method, path, body).await?;
        let status = resp.status();
        let bytes = resp.into_body().collect().await?.to_bytes();
        check(status, &bytes)
    }

    /// A streaming GET (logs). The caller reads the body incrementally.
    pub async fn stream(&self, path: &str) -> Result<Body> {
        let resp = self.send(Method::GET, path, None).await?;
        let status = resp.status();
        if !status.is_success() {
            let bytes = resp.into_body().collect().await?.to_bytes();
            check(status, &bytes)?;
            unreachable!("check fails on non-success status");
        }
        Ok(resp.into_body())
    }

    /// Upgrade a connection to a raw bidirectional stream (exec, console).
    pub async fn upgrade(&self, path: &str, protocol: &str) -> Result<Pin<Box<dyn Io>>> {
        let (status, body) = match &self.0 {
            Transport::Remote(r) => {
                let resp = r.send(Method::POST, path, None, Some(protocol)).await?;
                if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                    return Ok(Box::pin(resp.upgrade().await?));
                }
                (resp.status(), resp.bytes().await?)
            }
            here => {
                let req = hyper::Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header(http::header::HOST, "ownlab")
                    .header(http::header::CONNECTION, "upgrade")
                    .header(http::header::UPGRADE, protocol)
                    .body(http_body_util::Full::new(Bytes::new()))?;
                let resp = send_here(here, req).await?;
                if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                    return Ok(Box::pin(TokioIo::new(hyper::upgrade::on(resp).await?)));
                }
                (resp.status(), resp.into_body().collect().await?.to_bytes())
            }
        };
        check(status, &body)?;
        bail!("daemon did not upgrade the connection ({status})");
    }
}

/// Turn a non-2xx response into an error carrying the daemon's message.
fn check(status: StatusCode, body: &Bytes) -> Result<()> {
    if status.is_success() {
        return Ok(());
    }
    match serde_json::from_slice::<ErrorBody>(body) {
        Ok(e) => bail!("{}", e.error),
        Err(_) => bail!(
            "daemon returned {status}: {}",
            String::from_utf8_lossy(body)
        ),
    }
}
