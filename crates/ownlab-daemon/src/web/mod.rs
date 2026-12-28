//! The web console.
//!
//! - The console itself listens on the namespace's loopback ([`LISTEN`]).
//!   tailscaled's serve terminates HTTPS for the node's tailnet name and
//!   proxies to it (the registry, on the same name and port, keeps
//!   `/v2/`). Signing in takes a passkey (see [`auth`]); the API is the
//!   daemon's own (`/api/v1/...`, the same handlers as the CLI's socket),
//!   plus web sockets for terminals (see [`term`]).
//! - Until the node is on a tailnet, its login link has to reach someone:
//!   the setup page ([`SETUP_LISTEN`], published on the host's network,
//!   see [`setup`]) shows it, with a QR code, and nothing else. Once the
//!   node is on a tailnet, it only links to the console.
//!
//! - Other clients, such as the CLI on another machine, use the same API with
//!   an access token (see [`oauth`]), and AI agents use [MCP](crate::mcp).
//!
//! Requests are only answered for the console's own name (`Host`), and
//! anything that changes state must come from its origin (`Origin`), so
//! other sites can't drive it through a signed-in browser. Clients that
//! aren't browsers send no `Origin`; they get by with a token, never with
//! the console's cookie.

pub mod auth;
mod clients;
pub mod oauth;
mod setup;
mod term;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use bytes::Bytes;
use serde_json::json;

use crate::api::routes::{Api, Caller, read};
use crate::daemon::Daemon;
use auth::{Auth, Site};

/// The console, on the namespace's loopback (tailscaled proxies to it).
pub const LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5080);
/// The setup page, on the namespace's loopback (published on the host).
pub const SETUP_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5081);

/// The built frontend (`web/dist`, from `npm run build` in `web/`).
#[derive(rust_embed::Embed)]
#[folder = "../../web/dist"]
#[allow_missing = true]
struct Assets;

type D = State<Arc<Daemon>>;

/// Serve the console and its setup page until the daemon stops.
pub async fn run(d: Arc<Daemon>) {
    if !d.cfg.web_enabled() {
        if d.cfg.settings.mcp.enabled {
            tracing::warn!("[mcp] is enabled, but needs the web console, which is off");
        }
        return;
    }
    tokio::spawn(serve("setup page", SETUP_LISTEN, setup::router(d.clone())));
    serve("console", LISTEN, router(d)).await;
}

async fn serve(what: &'static str, addr: SocketAddr, router: Router) {
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("web {what}: binding {addr}: {e}");
            return;
        }
    };
    if let Err(e) = axum::serve(listener, router).await {
        tracing::error!("web {what}: {e}");
    }
}

/// Where the console is served, once the node has a tailnet name.
pub fn site(d: &Daemon) -> Option<Site> {
    let port = d.cfg.web_tailnet_port()?;
    let host = d.tailscale.as_ref()?.status().dns_name?;
    Some(Site { host, port })
}

/// The part of the API made for the console: terminals over web sockets,
/// and manifests as TOML.
pub fn routes() -> Api {
    term::routes()
        .merge(oauth::routes())
        .route(
            Method::POST,
            "/v1/manifest/parse",
            read(
                "parse_manifest",
                "Check a TOML manifest, and turn it into what `apply` takes",
            )
            .any_project()
            .returns::<ownlab_api::Manifest>("application/json"),
            parse_manifest,
        )
        .route(
            Method::GET,
            "/v1/projects/{project}/manifest.toml",
            read("manifest_toml", "The project as a TOML manifest").returns::<String>("text/plain"),
            manifest_toml,
        )
}

fn router(d: Arc<Daemon>) -> Router {
    let api = crate::api::router(d.clone());
    let mcp = crate::mcp::router(api.clone())
        .layer(middleware::from_fn_with_state(d.clone(), require_mcp));
    let api = api.layer(middleware::from_fn_with_state(d.clone(), require_caller));
    let signed_in = Router::new()
        .route("/auth/passkeys", get(list_passkeys))
        .route("/auth/passkeys/{id}", delete(remove_passkey))
        .merge(oauth::approval())
        .with_state(d.clone())
        .layer(middleware::from_fn_with_state(d.clone(), require_session));
    Router::new()
        .route("/auth/state", get(auth_state))
        .route("/auth/register/options", post(register_options))
        .route("/auth/register", post(register))
        .route("/auth/login/options", post(login_options))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .merge(oauth::public())
        .with_state(d.clone())
        .merge(signed_in)
        .merge(mcp)
        .nest("/api", api)
        .fallback(asset)
        .layer(middleware::from_fn_with_state(d, guard))
}

/// Only answer for the console's own name, require its origin for
/// anything that changes state, and set security headers.
async fn guard(State(d): D, req: Request, next: Next) -> Response {
    let Some(site) = site(&d) else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "the node isn't on a tailnet yet",
        );
    };
    if let Err((status, why)) = check_origin(&site, req.method(), req.uri().path(), req.headers()) {
        return error(status, &why);
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    for (k, v) in [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        (
            "content-security-policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
             connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
        ("strict-transport-security", "max-age=31536000"),
    ] {
        h.entry(k).or_insert(HeaderValue::from_static(v));
    }
    resp
}

/// The session of the console a request is made in. One with an access token
/// is in none, whatever its cookie: it may come from anywhere (see [`guard`]).
fn session_token(headers: &HeaderMap) -> Option<&str> {
    if headers.contains_key(header::AUTHORIZATION) {
        return None;
    }
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(auth::COOKIE)?.strip_prefix('='))
}

/// The passkey of the session a request is made in.
#[derive(Debug, Clone)]
struct SessionKey(String);

fn session_key(d: &Daemon, headers: &HeaderMap) -> Option<SessionKey> {
    session_token(headers)
        .and_then(|t| d.web_auth.session_passkey(t))
        .map(SessionKey)
}

/// For what only the console itself may do.
async fn require_session(State(d): D, mut req: Request, next: Next) -> Response {
    let Some(key) = session_key(&d, req.headers()) else {
        return error(StatusCode::UNAUTHORIZED, "sign in with your passkey");
    };
    req.extensions_mut().insert(key);
    next.run(req).await
}

/// The access token a request carries. One that isn't a proper token counts
/// too: such a request must not fall back to the cookie.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().unwrap_or("");
    let (scheme, token) = value.split_once(' ').unwrap_or_default();
    Some(if scheme.eq_ignore_ascii_case("bearer") {
        token.trim()
    } else {
        ""
    })
}

/// For the API: an access token, or else the console's session.
async fn require_caller(State(d): D, mut req: Request, next: Next) -> Response {
    let caller = match bearer_token(req.headers()) {
        Some(token) => d.web_auth.oauth.authenticate(token, false),
        None => session_key(&d, req.headers()).map(|_| Caller::OWNER),
    };
    let Some(caller) = caller else {
        let mut r = error(StatusCode::UNAUTHORIZED, "sign in first");
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return r;
    };
    req.extensions_mut().insert(caller);
    next.run(req).await
}

fn mcp_is_off() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "MCP is off: it is turned on under Settings, or with `[mcp] enabled = true`",
    )
}

/// For MCP: an access token made for it. Without, clients are told where to
/// sign in.
async fn require_mcp(State(d): D, mut req: Request, next: Next) -> Response {
    let Some(site) = site(&d).filter(|_| d.cfg.settings.mcp.enabled) else {
        return mcp_is_off();
    };
    let token = bearer_token(req.headers());
    if let Some(caller) = token.and_then(|t| d.web_auth.oauth.authenticate(t, true)) {
        req.extensions_mut().insert(caller);
        return next.run(req).await;
    }
    let mut challenge = format!(
        "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\", scope=\"write\"",
        site.origin()
    );
    if token.is_some() {
        challenge.push_str(", error=\"invalid_token\"");
    }
    let mut r = error(StatusCode::UNAUTHORIZED, "sign in first");
    if let Ok(v) = HeaderValue::from_str(&challenge) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

fn error(status: StatusCode, msg: &str) -> Response {
    (status, axum::Json(json!({ "error": msg }))).into_response()
}

fn anyhow_error(status: StatusCode, e: &anyhow::Error) -> Response {
    error(status, &format!("{e:#}"))
}

/// Whether the console answers a request at all.
fn check_origin(
    site: &Site,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, String)> {
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
    if host != Some(site.authority().as_str()) {
        let why = format!("open the console at {}", site.origin());
        return Err((StatusCode::MISDIRECTED_REQUEST, why));
    }
    let changes_state =
        !matches!(*method, Method::GET | Method::HEAD) || headers.contains_key(header::UPGRADE);
    let own = match headers.get(header::ORIGIN) {
        Some(o) => o.to_str().is_ok_and(|o| o == site.origin()),
        None => {
            bearer_token(headers).is_some()
                // These don't look at the cookie.
                || path.starts_with("/oauth/")
                || path == "/mcp"
        }
    };
    if changes_state && !own {
        let why = "cross-origin request refused".to_owned();
        return Err((StatusCode::FORBIDDEN, why));
    }
    Ok(())
}

fn with_cookie(mut resp: Response, cookie: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

/// The tailnet user tailscaled says the request comes from.
fn tailnet_user(headers: &HeaderMap) -> Option<String> {
    headers
        .get("tailscale-user-login")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

// ---------------------------------------------------------------------------
// Sign-in
// ---------------------------------------------------------------------------

async fn auth_state(State(d): D, headers: HeaderMap) -> Response {
    let signed_in = session_token(&headers).is_some_and(|t| d.web_auth.valid_session(t));
    match d.web_auth.has_passkeys() {
        Ok(registered) => axum::Json(json!({
            "registered": registered,
            "signed_in": signed_in,
            "user": tailnet_user(&headers),
        }))
        .into_response(),
        Err(e) => anyhow_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

/// The tailnet address tailscaled says the request comes from (it replaces
/// what clients send).
fn peer(headers: &HeaderMap) -> &str {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}

/// Registering takes a session, except for the first passkey. Returns the
/// session, or `None` if this may not register one.
fn may_register<'a>(d: &Daemon, headers: &'a HeaderMap) -> anyhow::Result<Option<Option<&'a str>>> {
    let session = session_token(headers).filter(|t| d.web_auth.valid_session(t));
    let first = !d.web_auth.has_passkeys()?;
    Ok((session.is_some() || first).then_some(session))
}

async fn register_options(State(d): D, headers: HeaderMap) -> Response {
    let Some(site) = site(&d) else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "not on a tailnet");
    };
    match may_register(&d, &headers) {
        Ok(Some(_)) => match d.web_auth.register_options(&site, peer(&headers)) {
            Ok(v) => axum::Json(v).into_response(),
            Err(e) => anyhow_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        },
        Ok(None) => error(StatusCode::UNAUTHORIZED, "sign in to add a passkey"),
        Err(e) => anyhow_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn register(State(d): D, headers: HeaderMap, body: Bytes) -> Response {
    let Some(site) = site(&d) else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "not on a tailnet");
    };
    let session = match may_register(&d, &headers) {
        Ok(Some(session)) => session,
        Ok(None) => return error(StatusCode::UNAUTHORIZED, "sign in to add a passkey"),
        Err(e) => return anyhow_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    let label = tailnet_user(&headers).unwrap_or_else(|| "passkey".to_owned());
    let session = match d.web_auth.register(&site, &body, &label, session) {
        Ok(s) => s,
        Err(e) => return anyhow_error(StatusCode::BAD_REQUEST, &e),
    };
    tracing::info!(%label, "web: registered a passkey");
    let resp = axum::Json(json!({ "ok": true })).into_response();
    match session {
        // The first passkey's holder is signed in right away.
        Some(token) => with_cookie(resp, &Auth::cookie(&token)),
        None => resp,
    }
}

async fn login_options(State(d): D, headers: HeaderMap) -> Response {
    let Some(site) = site(&d) else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "not on a tailnet");
    };
    match d.web_auth.login_options(&site, peer(&headers)) {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => anyhow_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn login(State(d): D, body: Bytes) -> Response {
    let Some(site) = site(&d) else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "not on a tailnet");
    };
    match d.web_auth.login(&site, &body) {
        Ok(token) => with_cookie(
            axum::Json(json!({ "ok": true })).into_response(),
            &Auth::cookie(&token),
        ),
        Err(e) => anyhow_error(StatusCode::UNAUTHORIZED, &e),
    }
}

async fn logout(State(d): D, headers: HeaderMap) -> Response {
    if let Some(t) = session_token(&headers) {
        d.web_auth.end_session(t);
    }
    with_cookie(
        axum::Json(json!({ "ok": true })).into_response(),
        &Auth::clear_cookie(),
    )
}

async fn list_passkeys(State(d): D) -> Response {
    match d.web_auth.passkeys() {
        Ok(keys) => axum::Json(
            keys.into_iter()
                .map(|k| {
                    json!({
                        "id": k.id,
                        "label": k.label,
                        "created_at": k.created_at.format(&time::format_description::well_known::Rfc3339).ok(),
                        "last_used": k.last_used.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()),
                    })
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => anyhow_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn remove_passkey(State(d): D, Path(id): Path<String>) -> Response {
    match d.web_auth.remove_passkey(&id) {
        Ok(true) => axum::Json(json!({ "ok": true })).into_response(),
        Ok(false) => error(StatusCode::NOT_FOUND, "no such passkey"),
        Err(e) => anyhow_error(StatusCode::CONFLICT, &e),
    }
}

// ---------------------------------------------------------------------------
// Manifests (the console edits them as TOML, like `ownlab apply`)
// ---------------------------------------------------------------------------

/// A TOML manifest as the JSON `POST /v1/apply` takes, or what's wrong
/// with it.
async fn parse_manifest(body: String) -> Response {
    match ownlab_api::manifest::Manifest::from_toml(&body) {
        Ok(m) => axum::Json(m).into_response(),
        Err(ownlab_api::Error::Invalid(errs)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            axum::Json(json!({
                "error": "the manifest is invalid",
                "problems": errs.iter().map(ToString::to_string).collect::<Vec<_>>(),
            })),
        )
            .into_response(),
        Err(e) => error(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string()),
    }
}

/// A project as a TOML manifest (`ownlab export`).
async fn manifest_toml(State(d): D, Path(project): Path<String>) -> Response {
    let Ok(project) = project.parse::<ownlab_api::Name>() else {
        return error(StatusCode::BAD_REQUEST, "invalid project name");
    };
    let rendered = d
        .store
        .load_project(&project)
        .map_err(|e| e.to_string())
        .and_then(|p| p.to_manifest(&project).to_toml().map_err(|e| e.to_string()));
    match rendered {
        Ok(t) => ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], t).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

// ---------------------------------------------------------------------------
// The frontend
// ---------------------------------------------------------------------------

/// A file of the built frontend; any other path (a client-side route) gets
/// `index.html`.
async fn asset(req: Request) -> Response {
    let path = req.uri().path().trim_start_matches('/');
    if let Some(file) = Assets::get(path).filter(|_| !path.is_empty()) {
        let immutable = path.starts_with("assets/");
        return Response::builder()
            .header(header::CONTENT_TYPE, file.metadata.mimetype())
            .header(
                header::CACHE_CONTROL,
                if immutable {
                    "public, max-age=31536000, immutable"
                } else {
                    "no-cache"
                },
            )
            .body(Body::from(file.data.into_owned()))
            .unwrap_or_default();
    }
    if path.starts_with("assets/") || path.starts_with("api/") || path.starts_with("auth/") {
        return error(StatusCode::NOT_FOUND, "not found");
    }
    match Assets::get("index.html") {
        Some(file) => Response::builder()
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-cache")
            .body(Body::from(file.data.into_owned()))
            .unwrap_or_default(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "This ownlab was built without its web console: run `npm ci && npm run build` \
             in web/ before building it.",
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The model is `proofs/Ownlab/Web.lean`.
    #[test]
    fn requests_are_answered_as_the_model_says() {
        let site = Site {
            host: "box.ts.net".into(),
            port: 5080,
        };
        for line in include_str!("../../testdata/requests.txt").lines().skip(2) {
            let w: Vec<&str> = line.split('\t').collect();
            let mut headers = HeaderMap::new();
            let mut add = |name, value: &str| {
                let value = match value {
                    "none" => return,
                    "bad" => HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
                    v => HeaderValue::from_str(v.strip_prefix('=').unwrap()).unwrap(),
                };
                headers.append(name, value);
            };
            if w[1] == "true" {
                add(header::UPGRADE, "=websocket");
            }
            add(header::HOST, w[3]);
            add(header::ORIGIN, w[4]);
            add(header::AUTHORIZATION, w[5]);
            for c in w[6].split(',').filter(|c| *c != "none") {
                add(header::COOKIE, c);
            }
            let method = Method::from_bytes(w[0].as_bytes()).unwrap();
            let verdict = match check_origin(&site, &method, w[2], &headers) {
                Ok(()) => "ok",
                Err((StatusCode::MISDIRECTED_REQUEST, _)) => "misdirected",
                Err(_) => "cross-origin",
            };
            assert_eq!(verdict, w[7], "{line}");
            let show = |v: Option<&str>| v.map_or("none".to_owned(), |v| format!("={v}"));
            assert_eq!(show(bearer_token(&headers)), w[8], "{line}");
            assert_eq!(show(session_token(&headers)), w[9], "{line}");
        }
    }
}
