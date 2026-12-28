//! The metadata HTTP server.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hmac::{Hmac, KeyInit, Mac};
use ownlab_api::api::S3Credentials;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;

use crate::signer::{Signer, random_bytes};

/// What the metadata service knows about an instance.
#[derive(Debug, Clone, Serialize)]
pub struct Identity {
    pub project: String,
    pub workload: String,
    pub instance: String,
    pub kind: String,
    pub hostname: String,
    pub image: String,
    pub image_digest: Option<String>,
    pub networks: Vec<NetworkInfo>,
    /// Secrets the workload may read.
    pub secrets: Vec<String>,
    /// Buckets the workload may use: (bucket, access).
    pub buckets: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkInfo {
    pub network: String,
    pub ip: Ipv4Addr,
    pub gateway: Ipv4Addr,
}

/// Daemon state the metadata service reads.
pub trait Backend: Send + Sync + 'static {
    fn identify(&self, ip: Ipv4Addr) -> Option<Identity>;
    fn user_data(&self, ip: Ipv4Addr) -> Option<String>;
    /// The secret's value if the instance at `ip` may read it.
    fn secret(&self, ip: Ipv4Addr, name: &str) -> Option<String>;
    /// Temporary S3 credentials for the instance's bucket grants.
    fn s3_credentials(&self, ip: Ipv4Addr) -> Option<S3Credentials>;
}

struct AppState {
    backend: Arc<dyn Backend>,
    signer: Signer,
    session_key: Vec<u8>,
}

type Shared = Arc<AppState>;

const SESSION_HEADER: &str = "x-ownlab-session";
const SESSION_TTL_HEADER: &str = "x-ownlab-session-ttl";
const MAX_SESSION_TTL: i64 = 6 * 3600;
const TOKEN_TTL: i64 = 600;

/// Build the router. Serve it with
/// `into_make_service_with_connect_info::<SocketAddr>()`.
pub fn router(backend: Arc<dyn Backend>, signer: Signer) -> anyhow::Result<Router> {
    let state = Arc::new(AppState {
        backend,
        signer,
        session_key: random_bytes(32)?,
    });
    Ok(Router::new()
        .route("/v1/session", put(create_session))
        .route("/v1/instance", get(instance))
        .route("/v1/user-data", get(user_data))
        .route("/v1/secrets/{name}", get(secret))
        .route("/v1/buckets/{name}/credentials", get(bucket_credentials))
        .route("/v1/identity/token", get(identity_token))
        .route("/.well-known/openid-configuration", get(openid))
        .route("/.well-known/jwks.json", get(jwks))
        .with_state(state))
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

fn peer_v4(addr: SocketAddr) -> Option<Ipv4Addr> {
    match addr.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

fn mac(key: &[u8], data: &str) -> Vec<u8> {
    let mut m =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(data.as_bytes());
    m.finalize().into_bytes().to_vec()
}

async fn create_session(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if headers.contains_key("x-forwarded-for") {
        return err(StatusCode::FORBIDDEN, "forwarded requests are not allowed");
    }
    let Some(ip) = peer_v4(peer) else {
        return err(StatusCode::FORBIDDEN, "unknown caller");
    };
    let ttl = headers
        .get(SESSION_TTL_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<i64>().ok());
    let Some(ttl) = ttl.filter(|t| (1..=MAX_SESSION_TTL).contains(t)) else {
        return err(
            StatusCode::BAD_REQUEST,
            "X-Ownlab-Session-TTL must be 1..21600 seconds",
        );
    };
    let payload = format!("{}|{ip}", now() + ttl);
    let token = format!(
        "{}.{}",
        B64.encode(&payload),
        B64.encode(mac(&s.session_key, &payload))
    );
    token.into_response()
}

/// Validate the session header and return the caller's identity.
#[allow(clippy::result_large_err)] // the error is the HTTP response itself
fn authorize(
    s: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Result<(Ipv4Addr, Identity), Response> {
    if headers.contains_key("x-forwarded-for") {
        return Err(err(
            StatusCode::FORBIDDEN,
            "forwarded requests are not allowed",
        ));
    }
    let ip = peer_v4(peer).ok_or_else(|| err(StatusCode::FORBIDDEN, "unknown caller"))?;
    let token = headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            err(
                StatusCode::UNAUTHORIZED,
                "missing X-Ownlab-Session header (PUT /v1/session first)",
            )
        })?;
    let valid = token.split_once('.').and_then(|(p, m)| {
        let payload = String::from_utf8(B64.decode(p).ok()?).ok()?;
        let given = B64.decode(m).ok()?;
        let mut check = <Hmac<Sha256> as KeyInit>::new_from_slice(&s.session_key).ok()?;
        check.update(payload.as_bytes());
        check.verify_slice(&given).ok()?;
        let (exp, tok_ip) = payload.split_once('|')?;
        (exp.parse::<i64>().ok()? >= now() && tok_ip == ip.to_string()).then_some(())
    });
    if valid.is_none() {
        return Err(err(StatusCode::UNAUTHORIZED, "invalid or expired session"));
    }
    let identity = s
        .backend
        .identify(ip)
        .ok_or_else(|| err(StatusCode::FORBIDDEN, "caller is not an ownlab instance"))?;
    Ok((ip, identity))
}

async fn instance(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    match authorize(&s, peer, &headers) {
        Ok((_, id)) => Json(id).into_response(),
        Err(r) => r,
    }
}

async fn user_data(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    match authorize(&s, peer, &headers) {
        Ok((ip, _)) => match s.backend.user_data(ip) {
            Some(data) => data.into_response(),
            None => err(StatusCode::NOT_FOUND, "this workload has no user data"),
        },
        Err(r) => r,
    }
}

async fn secret(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let (ip, _) = match authorize(&s, peer, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match s.backend.secret(ip, &name) {
        Some(v) => v.into_response(),
        None => err(
            StatusCode::NOT_FOUND,
            "no such secret granted to this workload",
        ),
    }
}

async fn bucket_credentials(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let (ip, id) = match authorize(&s, peer, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !id.buckets.iter().any(|(b, _)| *b == name) {
        return err(StatusCode::NOT_FOUND, "no grant for this bucket");
    }
    match s.backend.s3_credentials(ip) {
        Some(c) => Json(c).into_response(),
        None => err(StatusCode::NOT_FOUND, "no bucket grants"),
    }
}

#[derive(Debug, Deserialize)]
struct TokenQuery {
    audience: Option<String>,
}

async fn identity_token(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    let (_, id) = match authorize(&s, peer, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(aud) = q.audience.filter(|a| !a.is_empty()) else {
        return err(StatusCode::BAD_REQUEST, "audience is required");
    };
    let iat = now();
    let claims = json!({
        "iss": s.signer.issuer(),
        "sub": format!("{}/{}/{}", id.project, id.workload, id.instance),
        "aud": aud,
        "iat": iat,
        "nbf": iat,
        "exp": iat + TOKEN_TTL,
        "jti": uuid::Uuid::new_v4().to_string(),
        "ownlab": {
            "project": id.project,
            "workload": id.workload,
            "instance": id.instance,
            "kind": id.kind,
            "image_digest": id.image_digest,
        },
    });
    match s.signer.sign(&claims) {
        Ok(t) => t.into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn openid(State(s): State<Shared>) -> Response {
    Json(s.signer.openid_configuration()).into_response()
}

async fn jwks(State(s): State<Shared>) -> Response {
    Json(s.signer.jwks()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Knows every address.
    struct Everyone;

    impl Backend for Everyone {
        fn identify(&self, ip: Ipv4Addr) -> Option<Identity> {
            Some(Identity {
                project: "p".into(),
                workload: "w".into(),
                instance: ip.to_string(),
                kind: "container".into(),
                hostname: ip.to_string(),
                image: "i".into(),
                image_digest: None,
                networks: Vec::new(),
                secrets: Vec::new(),
                buckets: Vec::new(),
            })
        }
        fn user_data(&self, _: Ipv4Addr) -> Option<String> {
            None
        }
        fn secret(&self, _: Ipv4Addr, _: &str) -> Option<String> {
            None
        }
        fn s3_credentials(&self, _: Ipv4Addr) -> Option<S3Credentials> {
            None
        }
    }

    /// The model is `proofs/Ownlab/Metadata.lean`.
    #[tokio::test]
    async fn sessions_are_checked_as_the_model_says() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(AppState {
            backend: Arc::new(Everyone),
            signer: Signer::load_or_create(&dir.path().join("key"), "http://i").unwrap(),
            session_key: vec![1; 32],
        });
        let request = |peer: &str, forwarded: &str| {
            let mut headers = HeaderMap::new();
            if forwarded == "true" {
                headers.insert("x-forwarded-for", "10.0.0.9".parse().unwrap());
            }
            let ip: IpAddr = peer.parse().unwrap();
            (SocketAddr::new(ip, 4000), headers)
        };
        for line in include_str!("../testdata/sessions.txt").lines().skip(2) {
            let l: Vec<&str> = line.split(' ').collect();
            let (peer, mut headers) = request(l[1], l[2]);
            if l[0] == "create" {
                headers.insert(SESSION_TTL_HEADER, l[3].parse().unwrap());
                let made =
                    create_session(State(state.clone()), ConnectInfo(peer), headers.clone()).await;
                assert_eq!(made.status().is_success().to_string(), l[4], "{line}");
                if made.status().is_success() {
                    let body = axum::body::to_bytes(made.into_body(), 1 << 10).await;
                    let token = body.unwrap().to_vec();
                    headers.insert(SESSION_HEADER, token.as_slice().try_into().unwrap());
                    assert!(authorize(&state, peer, &headers).is_ok(), "{line}");
                }
                continue;
            }
            if l[3] != "none" {
                let t: Vec<&str> = l[3].split('/').collect();
                let expires = now() + t[0].parse::<i64>().unwrap();
                let payload = format!("{expires}|{}", t[1]);
                let key: &[u8] = if t[2] == "true" { &[1; 32] } else { &[2; 32] };
                let mac = B64.encode(mac(key, &payload));
                let token = format!("{}.{mac}", B64.encode(&payload));
                headers.insert(SESSION_HEADER, token.parse().unwrap());
            }
            let got = authorize(&state, peer, &headers);
            assert_eq!(got.is_ok().to_string(), l[4], "{line}");
        }
    }
}
