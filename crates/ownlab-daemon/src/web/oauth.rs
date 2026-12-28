//! Access for clients other than the console, such as the CLI on another
//! machine: a small OAuth 2 authorization server.
//!
//! - Where there is a browser, the client opens `/authorize` in it and gets
//!   a code back on a loopback address (authorization code flow with PKCE;
//!   RFC 8252, RFC 7636).
//! - Where there isn't, it asks for a code to show, and someone enters it at
//!   `/device` on any other machine (device flow; RFC 8628).
//!
//! - Other programs, such as Claude Code, come the first way too, but only get
//!   to use [MCP](crate::mcp), and only if that is on. What they publish about
//!   themselves says who they are (see [`clients`](super::clients)).
//!
//! Either way a person signed in to the console approves it there, and may
//! give less access than it asked for. That makes a grant: the client holds
//! a refresh token for it, which changes each time it is used, and gets
//! access tokens that last an hour. Only hashes of refresh tokens are stored;
//! access tokens are kept in memory, so clients get new ones when the daemon
//! restarts. Removing the passkey that approved a grant ends the grant.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use ownlab_api::auth::{
    CLIENT_ID, DEVICE_GRANT, DeviceAuthorization, GrantView, OAuthError, Scope, TokenResponse,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use super::auth::Site;
use super::auth::lock;
use super::clients::Clients;
use super::{D, SessionKey, error, peer, site, tailnet_user};
use crate::api::routes::{Api, Caller, admin};
use crate::api::{ApiError, R};
use crate::daemon::Daemon;
use crate::store::{GrantRecord, Store};

const ACCESS_TTL: Duration = Duration::from_hours(1);
/// A client that isn't used for this long has to sign in again.
const GRANT_TTL: time::Duration = time::Duration::days(90);
/// How long a client may take to notice that it renewed its tokens.
const RACE: time::Duration = time::Duration::minutes(1);
const CODE_TTL: Duration = Duration::from_mins(1);
const DEVICE_TTL: Duration = Duration::from_mins(10);
const POLL: Duration = Duration::from_secs(3);
/// Device sign-ins waiting for someone, in all and from one address:
/// anyone who reaches the console can start one.
const MAX_DEVICES: usize = 256;
const DEVICES_PER_PEER: usize = 16;
const MAX_CLIENT_NAME: usize = 64;

type Hash = [u8; 32];

fn hash(token: &str) -> Hash {
    Sha256::digest(token.as_bytes()).into()
}

fn random_token(prefix: &str) -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the OS random number generator works");
    format!("{prefix}{}", hex::encode(b))
}

/// A refresh token of a grant: a secret that all of the grant's have in common,
/// so that a copy of any one is noticed, and one of its own.
fn refresh_token(family: &str) -> String {
    format!("olg_{family}{}", random_token(""))
}

/// What a refresh token has in common with the grant's others.
fn family(token: &str) -> Option<&str> {
    let secrets = token.strip_prefix("olg_")?;
    secrets
        .get(..64)
        .filter(|_| secrets.len() == 128 && secrets.is_ascii())
}

/// Eight letters to read off one screen and type on another: no vowels (so
/// no words) and nothing that looks like something else.
fn user_code() -> String {
    const LETTERS: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
    let mut out = String::with_capacity(9);
    while out.len() < 9 {
        if out.len() == 4 {
            out.push('-');
        }
        let mut b = [0u8; 1];
        getrandom::fill(&mut b).expect("the OS random number generator works");
        // 240 is a multiple of 20: every letter is as likely.
        if b[0] < 240 {
            out.push(char::from(LETTERS[usize::from(b[0]) % LETTERS.len()]));
        }
    }
    out
}

/// What someone typed, as [`user_code`] writes it.
fn normal_user_code(s: &str) -> String {
    let letters: String = s
        .chars()
        .filter(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    match letters.split_at_checked(4) {
        Some((a, b)) => format!("{a}-{b}"),
        None => letters,
    }
}

/// What someone agreed to, before the client has collected it.
#[derive(Debug, Clone)]
struct Approval {
    client_id: String,
    /// What to call it.
    client: String,
    scope: Scope,
    passkey: String,
}

#[derive(Debug)]
struct Code {
    approval: Approval,
    challenge: String,
    redirect_uri: String,
    expires: Instant,
}

#[derive(Debug)]
enum Decision {
    Waiting,
    Approved(Approval),
    Denied,
}

#[derive(Debug)]
struct Device {
    user_code: String,
    client: String,
    scope: Scope,
    /// Where it asked from: its tailnet address and user.
    peer: String,
    user: Option<String>,
    decision: Decision,
    polled: Option<Instant>,
    expires: Instant,
}

#[derive(Debug)]
struct Access {
    grant: String,
    /// It is for MCP, and nothing else.
    mcp: bool,
    caller: Caller,
    expires: Instant,
    /// The hash of the refresh token that came along, until the client shows
    /// this one: then it has both.
    unseen: Option<String>,
}

/// Grants, their access tokens, and sign-ins in progress.
#[derive(Debug)]
pub struct OAuth {
    store: Store,
    clients: Clients,
    /// Every change to stored grants is made holding this.
    access: Mutex<HashMap<Hash, Access>>,
    codes: Mutex<HashMap<Hash, Code>>,
    devices: Mutex<HashMap<Hash, Device>>,
}

/// An error the client is told about, as OAuth names it.
#[derive(Debug)]
struct Refused(&'static str, String);

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        (
            StatusCode::BAD_REQUEST,
            [(header::CACHE_CONTROL, "no-store")],
            Json(OAuthError {
                error: self.0.into(),
                error_description: (!self.1.is_empty()).then_some(self.1),
            }),
        )
            .into_response()
    }
}

impl From<anyhow::Error> for Refused {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!("oauth: {e:#}");
        Self("server_error", format!("{e:#}"))
    }
}

fn invalid(what: impl Into<String>) -> Refused {
    Refused("invalid_request", what.into())
}

fn invalid_grant(what: &str) -> Refused {
    Refused("invalid_grant", what.into())
}

/// Whether a redirect stays on the client's own machine (RFC 8252, 7.3).
/// With no registered clients, nowhere else can be trusted with a code.
fn is_loopback(uri: &str) -> bool {
    uri.parse::<axum::http::Uri>().is_ok_and(|u| {
        u.scheme_str() == Some("http")
            && u.port_u16().is_some()
            && u.query().is_none()
            && u.authority().is_some_and(|a| {
                !a.as_str().contains('@') && matches!(a.host(), "127.0.0.1" | "[::1]")
            })
    })
}

/// A client's name for itself, fit to show.
fn client_name(name: Option<&str>) -> String {
    let name: String = name
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(MAX_CLIENT_NAME)
        .collect();
    match name.trim() {
        "" => "unnamed client".into(),
        n => n.into(),
    }
}

/// The address of the MCP server, which is what tokens for it are for.
pub fn mcp_url(site: &Site) -> String {
    format!("{}/mcp", site.origin())
}

/// Clients other than ownlab's own say what they want to use
/// (RFC 8707). There is only MCP for them.
fn check_resource(d: &Daemon, client_id: &str, resource: Option<&str>) -> Result<(), Refused> {
    let Some(r) = resource.filter(|_| client_id != CLIENT_ID) else {
        return Ok(());
    };
    if site(d).is_some_and(|s| mcp_url(&s) == r.trim_end_matches('/')) {
        return Ok(());
    }
    Err(Refused(
        "invalid_target",
        format!("this gives no access to `{r}`"),
    ))
}

fn parse_scope(s: Option<&str>) -> Result<Scope, Refused> {
    s.unwrap_or("write")
        .parse()
        .map_err(|e| Refused("invalid_scope", e))
}

impl OAuth {
    pub fn new(store: Store) -> Self {
        Self {
            store,
            clients: Clients::default(),
            access: Mutex::default(),
            codes: Mutex::default(),
            devices: Mutex::default(),
        }
    }

    /// Who presents an access token, to use MCP or the API itself.
    pub fn authenticate(&self, token: &str, mcp: bool) -> Option<Caller> {
        let mut access = lock(&self.access);
        let a = access.get_mut(&hash(token))?;
        if a.expires <= Instant::now() || a.mcp != mcp {
            return None;
        }
        if let Some(refresh) = &a.unseen {
            // The refresh token before that one isn't needed again.
            match self.confirm(&a.grant, refresh) {
                Ok(()) => a.unseen = None,
                Err(e) => tracing::warn!("oauth: {e:#}"),
            }
        }
        Some(a.caller.clone())
    }

    fn confirm(&self, grant: &str, refresh: &str) -> Result<()> {
        if let Some(mut g) = self.store.grant(grant)?
            && g.refresh == refresh
            && g.previous.take().is_some()
        {
            self.store.put_grant(&g)?;
        }
        Ok(())
    }

    /// Grants still good, newest first.
    fn grants(&self) -> Result<Vec<GrantRecord>> {
        let now = OffsetDateTime::now_utc();
        let mut all = self.store.grants()?;
        all.retain(|g| g.last_used + GRANT_TTL > now);
        all.sort_by_key(|g| std::cmp::Reverse(g.created_at));
        Ok(all)
    }

    /// End the grants `which` picks, and their access tokens.
    fn end(&self, which: impl Fn(&GrantRecord) -> bool) -> Result<usize> {
        let mut access = lock(&self.access);
        self.end_locked(&mut access, which)
    }

    fn end_locked(
        &self,
        access: &mut HashMap<Hash, Access>,
        which: impl Fn(&GrantRecord) -> bool,
    ) -> Result<usize> {
        let mut n = 0;
        for g in self.store.grants()?.into_iter().filter(which) {
            // First, so that a failure to write leaves nothing usable.
            access.retain(|_, a| a.grant != g.id);
            self.store.remove_grant(&g.id)?;
            tracing::info!(client = g.client, "oauth: access ended");
            n += 1;
        }
        Ok(n)
    }

    /// End what a passkey approved; every grant if `None`.
    pub fn end_approved_by(&self, passkey: Option<&str>) -> Result<usize> {
        self.end(|g| passkey.is_none_or(|p| g.passkey == p))
    }

    /// Turn an approval into a grant.
    fn issue(&self, approval: Approval) -> Result<TokenResponse, Refused> {
        let now = OffsetDateTime::now_utc();
        let mut access = lock(&self.access);
        // It may have been removed since, which ends what it approved.
        if !self
            .store
            .passkeys()?
            .iter()
            .any(|p| p.id == approval.passkey)
        {
            return Err(invalid_grant("the passkey that approved this was removed"));
        }
        self.end_locked(&mut access, |g| g.last_used + GRANT_TTL <= now)?;
        let family = random_token("");
        let refresh = refresh_token(&family);
        let grant = GrantRecord {
            id: random_token("")[..12].to_owned(),
            client_id: approval.client_id,
            client: approval.client,
            scope: approval.scope,
            passkey: approval.passkey,
            created_at: now,
            last_used: now,
            refresh: hex::encode(hash(&refresh)),
            previous: None,
            family: Some(hex::encode(hash(&family))),
        };
        self.store.put_grant(&grant)?;
        tracing::info!(client = grant.client, scope = %grant.scope, "oauth: access given");
        Ok(new_access(&mut access, &grant, refresh))
    }

    /// Exchange a refresh token for new tokens. The one before stays good
    /// until the new ones are seen in use, so a lost answer doesn't sign the
    /// client out. One used after that has been copied: that ends the grant,
    /// unless it comes so soon that two of the client's processes may just
    /// have renewed at once.
    fn refresh(&self, client_id: &str, token: &str) -> Result<TokenResponse, Refused> {
        let gone = || invalid_grant("this sign-in ended; sign in again");
        let hashed = hex::encode(hash(token));
        let mut access = lock(&self.access);
        let mut grants = self.grants()?;
        let is = |h: &Option<String>| h.as_ref() == Some(&hashed);
        let family = family(token);
        let family_hash = family.map(|f| hex::encode(hash(f)));
        let Some(i) = grants.iter().position(|g| {
            g.client_id == client_id
                && (g.refresh == hashed
                    || is(&g.previous)
                    || (family_hash.is_some() && g.family == family_hash))
        }) else {
            return Err(gone());
        };
        let mut g = grants.swap_remove(i);
        if g.refresh != hashed && !is(&g.previous) {
            if OffsetDateTime::now_utc() - g.last_used < RACE {
                return Err(gone());
            }
            tracing::warn!(
                client = g.client,
                "oauth: a used refresh token was used again"
            );
            self.end_locked(&mut access, |other| other.id == g.id)?;
            return Err(gone());
        }
        if g.refresh == hashed {
            g.previous = Some(hashed);
        } else {
            // Nobody got the tokens that came after this one.
            access.retain(|_, a| a.grant != g.id);
        }
        // Grants from before tokens had a family get one now.
        let family = family.map_or_else(|| random_token(""), str::to_owned);
        g.family = Some(hex::encode(hash(&family)));
        let refresh = refresh_token(&family);
        g.refresh = hex::encode(hash(&refresh));
        g.last_used = OffsetDateTime::now_utc();
        self.store.put_grant(&g)?;
        Ok(new_access(&mut access, &g, refresh))
    }

    /// End the grant a refresh or access token belongs to.
    fn sign_out(&self, token: &str) -> Result<()> {
        let hashed = hash(token);
        let mut access = lock(&self.access);
        let grant = access.get(&hashed).map(|a| a.grant.clone());
        let hashed = Some(hex::encode(hashed));
        self.end_locked(&mut access, |g| {
            Some(&g.id) == grant.as_ref()
                || Some(&g.refresh) == hashed.as_ref()
                || g.previous == hashed
        })?;
        Ok(())
    }

    /// A code the client exchanges for tokens, if it also has the verifier
    /// behind `challenge`.
    fn new_code(&self, approval: Approval, challenge: String, redirect_uri: String) -> String {
        let code = random_token("");
        let now = Instant::now();
        let mut codes = lock(&self.codes);
        codes.retain(|_, c| c.expires > now);
        codes.insert(
            hash(&code),
            Code {
                approval,
                challenge,
                redirect_uri,
                expires: now + CODE_TTL,
            },
        );
        code
    }

    fn redeem(
        &self,
        client_id: &str,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
    ) -> Result<Approval, Refused> {
        // Gone whatever comes of it: a code works once.
        let c = lock(&self.codes)
            .remove(&hash(code))
            .filter(|c| c.expires > Instant::now())
            .ok_or_else(|| invalid_grant("this code expired or was used"))?;
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash(verifier));
        if challenge != c.challenge
            || redirect_uri != c.redirect_uri
            || client_id != c.approval.client_id
        {
            return Err(invalid_grant("this code was made for another sign-in"));
        }
        Ok(c.approval)
    }

    fn start_device(
        &self,
        client: String,
        scope: Scope,
        peer: &str,
        user: Option<String>,
    ) -> Result<(String, String), Refused> {
        let now = Instant::now();
        let mut devices = lock(&self.devices);
        devices.retain(|_, d| d.expires > now);
        if devices.len() >= MAX_DEVICES
            || devices.values().filter(|d| d.peer == peer).count() >= DEVICES_PER_PEER
        {
            return Err(Refused(
                "slow_down",
                "too many sign-ins in progress; try again in a few minutes".into(),
            ));
        }
        let user_code = std::iter::repeat_with(user_code)
            .find(|c| devices.values().all(|d| d.user_code != *c))
            .expect("an endless iterator");
        let code = random_token("");
        devices.insert(
            hash(&code),
            Device {
                user_code: user_code.clone(),
                client,
                scope,
                peer: peer.to_owned(),
                user,
                decision: Decision::Waiting,
                polled: None,
                expires: now + DEVICE_TTL,
            },
        );
        Ok((code, user_code))
    }

    fn poll_device(&self, code: &str) -> Result<Approval, Refused> {
        let now = Instant::now();
        let mut devices = lock(&self.devices);
        let key = hash(code);
        let d = devices
            .get_mut(&key)
            .filter(|d| d.expires > now)
            .ok_or_else(|| Refused("expired_token", "this sign-in expired; start again".into()))?;
        match d.decision {
            Decision::Waiting => {
                // A little early is fine: clocks and networks jitter.
                let early = d.polled.is_some_and(|t| now - t < POLL.mul_f32(0.7));
                d.polled = Some(now);
                let e = if early {
                    "slow_down"
                } else {
                    "authorization_pending"
                };
                Err(Refused(e, String::new()))
            }
            Decision::Denied => {
                devices.remove(&key);
                Err(Refused("access_denied", "the sign-in was refused".into()))
            }
            Decision::Approved(_) => match devices.remove(&key).map(|d| d.decision) {
                Some(Decision::Approved(a)) => Ok(a),
                _ => unreachable!("it was just there"),
            },
        }
    }

    /// Run `f` on the device sign-in waiting under a user code.
    fn with_device<T>(&self, user_code: &str, f: impl FnOnce(&mut Device) -> T) -> Option<T> {
        let code = normal_user_code(user_code);
        lock(&self.devices)
            .values_mut()
            .find(|d| {
                d.user_code == code
                    && d.expires > Instant::now()
                    && matches!(d.decision, Decision::Waiting)
            })
            .map(f)
    }

    /// The person's answer to the device sign-in under a user code: what they
    /// give, or nothing to refuse it. `None` if none is waiting there.
    fn decide(
        &self,
        user_code: &str,
        granted: Option<&Scope>,
        passkey: &str,
    ) -> Option<Result<()>> {
        self.with_device(user_code, |d| {
            d.decision = match granted {
                None => Decision::Denied,
                Some(scope) => Decision::Approved(Approval {
                    client_id: CLIENT_ID.into(),
                    client: d.client.clone(),
                    scope: approve(&d.scope, scope)?,
                    passkey: passkey.to_owned(),
                }),
            };
            Ok(())
        })
    }
}

fn new_access(
    access: &mut HashMap<Hash, Access>,
    grant: &GrantRecord,
    refresh_token: String,
) -> TokenResponse {
    let now = Instant::now();
    access.retain(|_, a| a.expires > now);
    let token = random_token("ola_");
    access.insert(
        hash(&token),
        Access {
            grant: grant.id.clone(),
            mcp: grant.client_id != CLIENT_ID,
            caller: Caller {
                client: Some(grant.client.clone()),
                scope: grant.scope.clone(),
            },
            expires: now + ACCESS_TTL,
            unseen: Some(grant.refresh.clone()),
        },
    );
    TokenResponse {
        access_token: token,
        token_type: "Bearer".into(),
        expires_in: ACCESS_TTL.as_secs(),
        refresh_token,
        scope: grant.scope.to_string(),
    }
}

// ---------------------------------------------------------------------------
// For clients
// ---------------------------------------------------------------------------

/// What clients call themselves; none of it uses the console's session.
pub fn public() -> Router<Arc<Daemon>> {
    Router::new()
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(mcp_metadata),
        )
        .route("/oauth/token", post(token))
        .route("/oauth/device_authorization", post(device_authorization))
        .route("/oauth/revoke", post(revoke))
}

/// Authorization server metadata (RFC 8414).
async fn metadata(State(d): D) -> Response {
    let Some(site) = site(&d) else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "not on a tailnet");
    };
    let o = site.origin();
    Json(serde_json::json!({
        "issuer": o,
        "authorization_endpoint": format!("{o}/authorize"),
        "token_endpoint": format!("{o}/oauth/token"),
        "device_authorization_endpoint": format!("{o}/oauth/device_authorization"),
        "revocation_endpoint": format!("{o}/oauth/revoke"),
        "scopes_supported": ["read", "write", "admin"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", DEVICE_GRANT],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
        "client_id_metadata_document_supported": d.cfg.settings.mcp.enabled,
    }))
    .into_response()
}

/// Where clients of the MCP server sign in (RFC 9728).
async fn mcp_metadata(State(d): D) -> Response {
    let Some(site) = site(&d).filter(|_| d.cfg.settings.mcp.enabled) else {
        return super::mcp_is_off();
    };
    Json(serde_json::json!({
        "resource": mcp_url(&site),
        "resource_name": "ownlab",
        "authorization_servers": [site.origin()],
        "scopes_supported": ["read", "write"],
        "bearer_methods_supported": ["header"],
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct TokenRequest {
    grant_type: String,
    client_id: String,
    code: Option<String>,
    code_verifier: Option<String>,
    redirect_uri: Option<String>,
    device_code: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

async fn token(State(d): D, Form(q): Form<TokenRequest>) -> Result<Response, Refused> {
    fn need<'a>(v: Option<&'a String>, what: &str) -> Result<&'a str, Refused> {
        v.map(String::as_str)
            .ok_or_else(|| invalid(format!("`{what}` is missing")))
    }
    check_resource(&d, &q.client_id, q.resource.as_deref())?;
    let oauth = &d.web_auth.oauth;
    let tokens = match q.grant_type.as_str() {
        "authorization_code" => oauth.issue(oauth.redeem(
            &q.client_id,
            need(q.code.as_ref(), "code")?,
            need(q.code_verifier.as_ref(), "code_verifier")?,
            need(q.redirect_uri.as_ref(), "redirect_uri")?,
        )?)?,
        "refresh_token" => oauth.refresh(
            &q.client_id,
            need(q.refresh_token.as_ref(), "refresh_token")?,
        )?,
        DEVICE_GRANT => {
            oauth.issue(oauth.poll_device(need(q.device_code.as_ref(), "device_code")?)?)?
        }
        other => {
            return Err(Refused(
                "unsupported_grant_type",
                format!("`{other}` is not supported"),
            ));
        }
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(tokens)).into_response())
}

#[derive(Debug, Deserialize)]
struct DeviceRequest {
    client_id: String,
    client_name: Option<String>,
    scope: Option<String>,
}

async fn device_authorization(
    State(d): D,
    headers: HeaderMap,
    Form(q): Form<DeviceRequest>,
) -> Result<Response, Refused> {
    if q.client_id != CLIENT_ID {
        return Err(Refused(
            "invalid_client",
            format!("unknown client `{}`", q.client_id),
        ));
    }
    let site = site(&d).ok_or_else(|| invalid("not on a tailnet"))?;
    let (device_code, user_code) = d.web_auth.oauth.start_device(
        client_name(q.client_name.as_deref()),
        parse_scope(q.scope.as_deref())?,
        peer(&headers),
        tailnet_user(&headers),
    )?;
    let verification_uri = format!("{}/device", site.origin());
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(DeviceAuthorization {
            device_code,
            verification_uri_complete: format!("{verification_uri}?code={user_code}"),
            verification_uri,
            user_code,
            expires_in: DEVICE_TTL.as_secs(),
            interval: POLL.as_secs(),
        }),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
struct RevokeRequest {
    token: String,
}

async fn revoke(State(d): D, Form(q): Form<RevokeRequest>) -> Result<StatusCode, Refused> {
    d.web_auth.oauth.sign_out(&q.token)?;
    Ok(StatusCode::OK)
}

// ---------------------------------------------------------------------------
// For the person approving, signed in to the console
// ---------------------------------------------------------------------------

/// The console's side. The caller puts these behind its session.
pub fn approval() -> Router<Arc<Daemon>> {
    Router::new()
        .route("/auth/authorize", get(show_client).post(authorize))
        .route("/auth/device/{code}", get(show_device).post(decide_device))
}

/// What is asked for, as the approval page shows it.
#[derive(Debug, Serialize)]
struct Asked {
    client: String,
    #[serde(flatten)]
    scope: Scope,
    /// The tailnet address and user a device asked from.
    from: String,
    user: Option<String>,
}

/// Who sent the browser to `/authorize`, and where it goes back to.
#[derive(Debug, Deserialize)]
struct ClientRequest {
    client_id: String,
    client_name: Option<String>,
    redirect_uri: String,
    resource: Option<String>,
}

/// A client whose request is in order, as the approval page shows it.
#[derive(Debug, Serialize)]
struct ClientView {
    name: String,
    /// The site that vouches for the name; none for ownlab's own CLI, which
    /// just says it.
    site: Option<String>,
    /// The host the browser goes back to.
    back_to: String,
}

async fn check_client(d: &Daemon, q: &ClientRequest) -> Result<ClientView> {
    let host = |uri: &str| -> Option<String> {
        Some(uri.parse::<axum::http::Uri>().ok()?.host()?.to_owned())
    };
    let (name, site, allowed) = if q.client_id == CLIENT_ID {
        let name = client_name(q.client_name.as_deref());
        (name, None, is_loopback(&q.redirect_uri))
    } else {
        if !d.cfg.settings.mcp.enabled {
            bail!("MCP is off: only `ownlab login` can ask for access");
        }
        check_resource(d, &q.client_id, q.resource.as_deref()).map_err(|e| anyhow::anyhow!(e.1))?;
        let m = d.web_auth.oauth.clients.get(&q.client_id).await?;
        let allowed = m.allows_redirect(&q.redirect_uri);
        (
            client_name(Some(&m.client_name)),
            host(&q.client_id),
            allowed,
        )
    };
    let back_to = host(&q.redirect_uri)
        .filter(|_| allowed)
        .with_context(|| format!("{name} may not be answered at `{}`", q.redirect_uri))?;
    Ok(ClientView {
        name,
        site,
        back_to,
    })
}

async fn show_client(State(d): D, Query(q): Query<ClientRequest>) -> Response {
    match check_client(&d, &q).await {
        Ok(c) => Json(c).into_response(),
        Err(e) => super::anyhow_error(StatusCode::BAD_REQUEST, &e),
    }
}

#[derive(Debug, Deserialize)]
struct AuthorizeRequest {
    #[serde(flatten)]
    client: ClientRequest,
    /// What was asked for.
    scope: Option<String>,
    code_challenge: String,
    code_challenge_method: String,
    state: Option<String>,
    /// What the person gives; none refuses.
    granted: Option<Scope>,
}

/// The person's answer to a client that sent their browser to `/authorize`:
/// where to send the browser back to.
async fn authorize(
    State(d): D,
    Extension(SessionKey(passkey)): Extension<SessionKey>,
    Json(q): Json<AuthorizeRequest>,
) -> Response {
    match answer(&d, q, passkey).await {
        Ok(redirect) => Json(serde_json::json!({ "redirect": redirect })).into_response(),
        Err(e) => super::anyhow_error(StatusCode::BAD_REQUEST, &e),
    }
}

async fn answer(d: &Daemon, q: AuthorizeRequest, passkey: String) -> Result<String> {
    let client = check_client(d, &q.client).await?;
    if q.code_challenge_method != "S256" || q.code_challenge.len() != 43 {
        bail!("the request has no S256 code challenge");
    }
    let asked = parse_scope(q.scope.as_deref()).map_err(|e| anyhow::anyhow!(e.1))?;
    let redirect_uri = q.client.redirect_uri;
    let mut answer = vec![match q.granted {
        None => ("error", "access_denied".to_owned()),
        Some(scope) => {
            let approval = Approval {
                client_id: q.client.client_id,
                client: match client.site {
                    Some(site) => format!("{} ({site})", client.name),
                    None => client.name,
                },
                scope: approve(&asked, &scope)?,
                passkey,
            };
            let code = d
                .web_auth
                .oauth
                .new_code(approval, q.code_challenge, redirect_uri.clone());
            ("code", code)
        }
    }];
    answer.extend(q.state.map(|s| ("state", s)));
    answer.extend(site(d).map(|s| ("iss", s.origin())));
    let mut out = redirect_uri;
    for (k, v) in answer {
        out.push(if out.contains('?') { '&' } else { '?' });
        out.push_str(k);
        out.push('=');
        out.extend(percent_encoding::utf8_percent_encode(
            &v,
            percent_encoding::NON_ALPHANUMERIC,
        ));
    }
    Ok(out)
}

/// `granted`, if it is no more than was asked for.
fn approve(asked: &Scope, granted: &Scope) -> Result<Scope> {
    // Again as text: that checks and sorts it.
    let scope: Scope = granted.to_string().parse().map_err(anyhow::Error::msg)?;
    if !scope.within(asked) {
        bail!("that is more access than was asked for");
    }
    Ok(scope)
}

const NO_DEVICE: &str = "no sign-in is waiting under this code: it may have expired";

async fn show_device(State(d): D, Path(code): Path<String>) -> Response {
    let asked = d.web_auth.oauth.with_device(&code, |d| Asked {
        client: d.client.clone(),
        scope: d.scope.clone(),
        from: d.peer.clone(),
        user: d.user.clone(),
    });
    match asked {
        Some(a) => Json(a).into_response(),
        None => error(StatusCode::NOT_FOUND, NO_DEVICE),
    }
}

#[derive(Debug, Deserialize)]
struct DeviceDecision {
    granted: Option<Scope>,
}

async fn decide_device(
    State(d): D,
    Extension(SessionKey(passkey)): Extension<SessionKey>,
    Path(code): Path<String>,
    Json(q): Json<DeviceDecision>,
) -> Response {
    let oauth = &d.web_auth.oauth;
    match oauth.decide(&code, q.granted.as_ref(), &passkey) {
        Some(Ok(())) => Json(serde_json::json!({ "ok": true })).into_response(),
        Some(Err(e)) => super::anyhow_error(StatusCode::BAD_REQUEST, &e),
        None => error(StatusCode::NOT_FOUND, NO_DEVICE),
    }
}

// ---------------------------------------------------------------------------
// Managing grants, in the API
// ---------------------------------------------------------------------------

pub fn routes() -> Api {
    Api::default()
        .route(
            Method::GET,
            "/v1/grants",
            admin("list_grants", "Clients that were given access"),
            list,
        )
        .route(
            Method::DELETE,
            "/v1/grants/{id}",
            admin("delete_grant", "End a client's access"),
            remove,
        )
}

async fn list(State(d): D) -> R<Json<Vec<GrantView>>> {
    let grants = d.web_auth.oauth.grants()?;
    Ok(Json(
        grants
            .into_iter()
            .map(|g| GrantView {
                id: g.id,
                mcp: g.client_id != CLIENT_ID,
                client: g.client,
                scope: g.scope,
                created_at: g.created_at,
                last_used: g.last_used,
                expires_at: g.last_used + GRANT_TTL,
            })
            .collect(),
    ))
}

async fn remove(State(d): D, Path(id): Path<String>) -> R<StatusCode> {
    match d.web_auth.oauth.end(|g| g.id == id)? {
        0 => Err(ApiError::not_found("this access")),
        _ => Ok(StatusCode::NO_CONTENT),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::PasskeyRecord;

    fn oauth() -> (OAuth, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db")).unwrap();
        for id in ["k1", "k2"] {
            store
                .put_passkey(&PasskeyRecord {
                    id: id.into(),
                    label: "test".into(),
                    created_at: OffsetDateTime::now_utc(),
                    last_used: None,
                    static_state: String::new(),
                    dynamic_state: String::new(),
                })
                .unwrap();
        }
        (OAuth::new(store), dir)
    }

    fn approval(passkey: &str) -> Approval {
        Approval {
            client_id: CLIENT_ID.into(),
            client: "test".into(),
            scope: "write project:shop".parse().unwrap(),
            passkey: passkey.into(),
        }
    }

    const REDIRECT: &str = "http://127.0.0.1:4000/callback";

    #[test]
    fn codes_work_once_and_only_with_their_verifier() {
        let (o, _dir) = oauth();
        // RFC 7636, appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let code = || o.new_code(approval("k1"), challenge.into(), REDIRECT.into());
        let c = code();
        assert!(o.redeem(CLIENT_ID, &c, verifier, REDIRECT).is_ok());
        assert!(o.redeem(CLIENT_ID, &c, verifier, REDIRECT).is_err());
        // A wrong guess uses it up too.
        let c = code();
        assert!(o.redeem(CLIENT_ID, &c, "wrong", REDIRECT).is_err());
        assert!(o.redeem(CLIENT_ID, &c, verifier, REDIRECT).is_err());
        assert!(
            o.redeem(CLIENT_ID, &code(), verifier, "http://127.0.0.1:1/x")
                .is_err()
        );
    }

    #[test]
    fn tokens_carry_what_was_approved() {
        let (o, _dir) = oauth();
        let t = o.issue(approval("k1")).unwrap();
        assert_eq!(t.scope, "write project:shop");
        let caller = o.authenticate(&t.access_token, false).unwrap();
        assert_eq!(caller.scope.to_string(), t.scope);
        assert!(o.authenticate(&t.refresh_token, false).is_none());
        assert!(o.authenticate("", false).is_none());
        // Secrets aren't stored as they are.
        let stored = serde_json::to_string(&o.store.grants().unwrap()).unwrap();
        assert!(!stored.contains(&t.refresh_token[4..]));
        o.sign_out(&t.refresh_token).unwrap();
        assert!(o.authenticate(&t.access_token, false).is_none());
        assert!(o.refresh(CLIENT_ID, &t.refresh_token).is_err());
    }

    #[test]
    fn a_lost_answer_does_not_sign_out() {
        let (o, _dir) = oauth();
        let first = o.issue(approval("k1")).unwrap();
        let lost = o.refresh(CLIENT_ID, &first.refresh_token).unwrap();
        let again = o.refresh(CLIENT_ID, &first.refresh_token).unwrap();
        // The lost ones are void.
        assert!(o.authenticate(&lost.access_token, false).is_none());
        assert!(o.authenticate(&again.access_token, false).is_some());
        let next = o.refresh(CLIENT_ID, &again.refresh_token).unwrap();
        assert!(o.authenticate(&next.access_token, false).is_some());
    }

    #[test]
    fn a_copied_refresh_token_ends_the_grant() {
        let (o, _dir) = oauth();
        let first = o.issue(approval("k1")).unwrap();
        let second = o.refresh(CLIENT_ID, &first.refresh_token).unwrap();
        assert!(o.authenticate(&second.access_token, false).is_some());
        // Right away, it can be the client racing itself.
        assert!(o.refresh(CLIENT_ID, &first.refresh_token).is_err());
        assert_eq!(o.grants().unwrap().len(), 1);
        let mut g = o.store.grants().unwrap().remove(0);
        g.last_used -= RACE;
        o.store.put_grant(&g).unwrap();
        assert!(o.refresh(CLIENT_ID, &first.refresh_token).is_err());
        assert!(o.authenticate(&second.access_token, false).is_none());
        assert!(o.refresh(CLIENT_ID, &second.refresh_token).is_err());
        assert!(o.grants().unwrap().is_empty());
    }

    #[test]
    fn a_copy_is_noticed_however_old() {
        let (o, _dir) = oauth();
        let first = o.issue(approval("k1")).unwrap();
        // Whoever copied it renews it while the client is away.
        let mut theirs = first.clone();
        for _ in 0..3 {
            theirs = o.refresh(CLIENT_ID, &theirs.refresh_token).unwrap();
            assert!(o.authenticate(&theirs.access_token, false).is_some());
        }
        let mut g = o.store.grants().unwrap().remove(0);
        g.last_used -= RACE;
        o.store.put_grant(&g).unwrap();
        assert!(o.refresh(CLIENT_ID, &first.refresh_token).is_err());
        assert!(o.authenticate(&theirs.access_token, false).is_none());
        assert!(o.refresh(CLIENT_ID, &theirs.refresh_token).is_err());
    }

    #[test]
    fn grants_from_before_token_families_go_on() {
        let (o, _dir) = oauth();
        o.issue(approval("k1")).unwrap();
        let mut g = o.store.grants().unwrap().remove(0);
        (g.refresh, g.family) = (hex::encode(hash("olg_old")), None);
        o.store.put_grant(&g).unwrap();
        let next = o.refresh(CLIENT_ID, "olg_old").unwrap();
        assert!(o.authenticate(&next.access_token, false).is_some());
        assert!(o.refresh(CLIENT_ID, &next.refresh_token).is_ok());
    }

    #[test]
    fn grants_end_with_their_passkey() {
        let (o, _dir) = oauth();
        let a = o.issue(approval("k1")).unwrap();
        let b = o.issue(approval("k2")).unwrap();
        o.store.remove_passkey("k1").unwrap();
        assert_eq!(o.end_approved_by(Some("k1")).unwrap(), 1);
        assert!(o.authenticate(&a.access_token, false).is_none());
        assert!(o.authenticate(&b.access_token, false).is_some());
        // Also when it is removed before the client has its tokens.
        assert!(o.issue(approval("k1")).is_err());
        assert_eq!(o.end_approved_by(None).unwrap(), 1);
        assert!(o.authenticate(&b.access_token, false).is_none());
    }

    #[test]
    fn tokens_of_other_clients_are_for_mcp() {
        let (o, _dir) = oauth();
        let mut a = approval("k1");
        a.client_id = "https://claude.ai/client".into();
        let theirs = o.issue(a.clone()).unwrap();
        assert!(o.authenticate(&theirs.access_token, true).is_some());
        assert!(o.authenticate(&theirs.access_token, false).is_none());
        let ours = o.issue(approval("k1")).unwrap();
        assert!(o.authenticate(&ours.access_token, true).is_none());
        // Nor can one client use what another was given.
        assert!(o.refresh(CLIENT_ID, &theirs.refresh_token).is_err());
        assert!(o.refresh(&a.client_id, &theirs.refresh_token).is_ok());
        let code = o.new_code(a, String::new(), REDIRECT.into());
        assert!(o.redeem(CLIENT_ID, &code, "", REDIRECT).is_err());
    }

    #[test]
    fn unused_grants_expire() {
        let (o, _dir) = oauth();
        let t = o.issue(approval("k1")).unwrap();
        let mut g = o.store.grants().unwrap().remove(0);
        g.last_used -= GRANT_TTL;
        o.store.put_grant(&g).unwrap();
        assert!(o.refresh(CLIENT_ID, &t.refresh_token).is_err());
        assert!(o.grants().unwrap().is_empty());
        // Signing in clears them out.
        o.issue(approval("k1")).unwrap();
        assert_eq!(o.store.grants().unwrap().len(), 1);
    }

    #[test]
    fn device_flow() {
        let (o, _dir) = oauth();
        let start = |peer: &str| o.start_device("test".into(), Scope::ALL, peer, None);
        let poll = |code: &str| o.poll_device(code).map_err(|e| e.0);
        let (device, user) = start("one").unwrap();
        assert_eq!(poll(&device).unwrap_err(), "authorization_pending");
        assert_eq!(poll(&device).unwrap_err(), "slow_down");
        assert_eq!(poll("nope").unwrap_err(), "expired_token");
        // As people type it.
        let typed = user.to_lowercase().replace('-', " ");
        o.with_device(&typed, |d| d.decision = Decision::Approved(approval("k1")))
            .unwrap();
        // It is no longer waiting for an answer.
        assert!(o.with_device(&user, |_| ()).is_none());
        assert!(poll(&device).is_ok());
        assert_eq!(poll(&device).unwrap_err(), "expired_token");

        let (device, user) = start("one").unwrap();
        o.with_device(&user, |d| d.decision = Decision::Denied);
        assert_eq!(poll(&device).unwrap_err(), "access_denied");

        for _ in 0..DEVICES_PER_PEER {
            start("one").unwrap();
        }
        assert!(start("one").is_err());
        assert!(start("two").is_ok());
    }

    #[test]
    fn approving_gives_no_more_than_was_asked() {
        let ok = |asked: &str, granted: Scope| approve(&asked.parse().unwrap(), &granted).is_ok();
        let s = |s: &str| s.parse::<Scope>().unwrap();
        assert!(ok("write", s("read project:shop")));
        assert!(!ok("read", s("write")));
        assert!(!ok("write project:shop", s("write")));
    }

    /// As in the vectors, with commas.
    fn scope(s: &str) -> Scope {
        let (level, projects) = s.split_once(',').unwrap_or((s, ""));
        let projects = projects.split(',').filter(|p| !p.is_empty());
        Scope {
            level: level.parse::<Scope>().unwrap().level,
            projects: projects
                .map(|p| p.strip_prefix("project:").unwrap().parse().unwrap())
                .collect(),
        }
    }

    /// The model is `proofs/Ownlab/Web.lean`.
    #[test]
    fn scopes_are_within_as_the_model_says() {
        for line in include_str!("../../testdata/scopes.txt").lines().skip(2) {
            let w: Vec<&str> = line.split(' ').collect();
            let (asked, granted) = (scope(w[0]), scope(w[1]));
            let given = approve(&asked, &granted).ok();
            let given = given.map_or("none".into(), |s| s.to_string().replace(' ', ","));
            assert_eq!(given, w[2], "{line}");
            let caller = Caller {
                client: None,
                scope: asked,
            };
            let project = Some(w[4]).filter(|p| *p != "none");
            let allowed =
                crate::api::routes::authorize(Some(&caller), project, scope(w[3]).level, false);
            assert_eq!(allowed.is_ok().to_string(), w[5], "{line}");
        }
    }

    impl OAuth {
        /// As if everything had happened this much earlier.
        fn wait(&self, t: Duration) {
            let back = |i: &mut Instant| *i = i.checked_sub(t).unwrap();
            for mut g in self.store.grants().unwrap() {
                g.last_used -= t;
                self.store.put_grant(&g).unwrap();
            }
            for a in lock(&self.access).values_mut() {
                back(&mut a.expires);
            }
            for c in lock(&self.codes).values_mut() {
                back(&mut c.expires);
            }
            for d in lock(&self.devices).values_mut() {
                back(&mut d.expires);
                d.polled.iter_mut().for_each(back);
            }
        }
    }

    /// The model is `proofs/Ownlab/SignIn.lean`.
    #[test]
    fn access_is_given_as_the_model_says() {
        let text = include_str!("../../testdata/sign_in.txt");
        for case in text.split("case ").skip(1) {
            let dir = tempfile::tempdir().unwrap();
            let auth = super::super::auth::Auth::new(Store::open(&dir.path().join("db")).unwrap());
            let o = &auth.oauth;
            // The secrets, and the codes that devices show, by the model's
            // names for them.
            let mut secrets = HashMap::<String, String>::new();
            let mut shown = HashMap::<String, String>::new();
            for line in case.lines().skip(1) {
                let w: Vec<&str> = line.split(' ').collect();
                let at = format!("{line} in case {case}");
                let secret = |n: &str| secrets.get(n).cloned().unwrap_or_else(|| "nope".into());
                // Secrets that this made, by name.
                let mut made: Vec<(&str, String)> = Vec::new();
                let mut tokens = |t: Result<TokenResponse, Refused>, w: &[&'static str]| match t {
                    Ok(t) => {
                        assert_eq!(w.len(), 2, "{at}");
                        made.push((w[0], t.access_token));
                        made.push((w[1], t.refresh_token));
                    }
                    Err(e) => assert_eq!(w, ["none"], "{at}: {e:?}"),
                };
                match w[0] {
                    "wait" => {
                        let t = Duration::from_secs(w[1].parse().unwrap());
                        auth.wait(t);
                        o.wait(t);
                    }
                    "login" => match auth.log_in(w[1]) {
                        Some(token) => made.push((w[2], token)),
                        None => assert_eq!(w[2], "none", "{at}"),
                    },
                    "register" => {
                        let session = (w[2] != "none").then(|| secret(w[2]));
                        match auth.add(w[1], session.as_deref()) {
                            Ok(Some(token)) => made.push((w[3], token)),
                            r => assert_eq!(r.is_ok().to_string(), w[3], "{at}"),
                        }
                    }
                    "remove" => {
                        assert_eq!(auth.remove_passkey(w[1]).is_ok().to_string(), w[2], "{at}");
                    }
                    "reset" => drop(auth.reset().unwrap()),
                    "logout" => auth.end_session(&secret(w[1])),
                    "authorize" => {
                        let code = auth.session_passkey(&secret(w[1])).and_then(|passkey| {
                            let approval = Approval {
                                client_id: w[2].into(),
                                client: "test".into(),
                                scope: approve(&scope(w[3]), &scope(w[4])).ok()?,
                                passkey,
                            };
                            let challenge =
                                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash(w[5]));
                            Some(o.new_code(approval, challenge, w[6].into()))
                        });
                        match code {
                            Some(code) => made.push((w[7], code)),
                            None => assert_eq!(w[7], "none", "{at}"),
                        }
                    }
                    "code" => {
                        let a = o.redeem(w[1], &secret(w[2]), w[3], w[4]);
                        tokens(a.and_then(|a| o.issue(a)), &w[5..]);
                    }
                    "device" => {
                        let d = o.start_device("test".into(), scope(w[1]), w[2], None);
                        let (code, user_code) = d.unwrap();
                        made.push((w[2], code));
                        shown.insert(w[2].into(), user_code);
                    }
                    "decide" => {
                        let code = shown.get(w[2]).map_or("nope", String::as_str);
                        let granted = (w[3] != "none").then(|| scope(w[3]));
                        let done = auth
                            .session_passkey(&secret(w[1]))
                            .and_then(|k| o.decide(code, granted.as_ref(), &k))
                            .is_some_and(|r| r.is_ok());
                        assert_eq!(done.to_string(), w[4], "{at}");
                    }
                    "poll" => {
                        let a = o.poll_device(&secret(w[1]));
                        assert_eq!(
                            a.as_ref().map_or_else(|e| e.0, |_| "approved"),
                            w[2],
                            "{at}"
                        );
                        tokens(a.and_then(|a| o.issue(a)), &w[3..]);
                    }
                    "refresh" => tokens(o.refresh(w[1], &secret(w[2])), &w[3..]),
                    "use" => {
                        let caller = o.authenticate(&secret(w[1]), w[2] == "true");
                        let scope = caller.map(|c| c.scope.to_string().replace(' ', ","));
                        assert_eq!(scope.as_deref().unwrap_or("none"), w[3], "{at}");
                    }
                    "signout" => o.sign_out(&secret(w[1])).unwrap(),
                    "left" => {
                        let keys: Vec<_> =
                            auth.passkeys().unwrap().into_iter().map(|k| k.id).collect();
                        let keys = if keys.is_empty() {
                            "none".into()
                        } else {
                            keys.join(",")
                        };
                        assert_eq!(keys, w[1], "{case}");
                        assert_eq!(o.grants().unwrap().len().to_string(), w[2], "{case}");
                        let access = lock(&o.access);
                        let now = Instant::now();
                        let good = access.values().filter(|a| a.expires > now).count();
                        assert_eq!(good.to_string(), w[3], "{case}");
                    }
                    other => panic!("{other}"),
                }
                secrets.extend(made.into_iter().map(|(n, s)| (n.to_owned(), s)));
            }
        }
    }

    #[test]
    fn redirects_stay_on_the_machine() {
        for ok in [REDIRECT, "http://[::1]:4000/"] {
            assert!(is_loopback(ok), "{ok}");
        }
        for bad in [
            "https://evil.example/callback",
            "http://127.0.0.1.evil.example:80/",
            "http://127.0.0.1@evil.example:80/",
            "http://user@127.0.0.1:80/",
            "http://localhost:4000/",
            "http://127.0.0.1/",
            "http://127.0.0.1:4000/?code=x",
            "javascript:alert(1)",
        ] {
            assert!(!is_loopback(bad), "{bad}");
        }
    }

    #[test]
    fn user_codes() {
        let c = user_code();
        assert_eq!((c.len(), c.as_bytes()[4]), (9, b'-'));
        assert_eq!(normal_user_code(&c), c);
        assert_eq!(normal_user_code(" bcdf ghjk "), "BCDF-GHJK");
        assert_eq!(client_name(Some("a\u{202e}b\nc")), "abc");
        assert_eq!(client_name(Some("  ")), "unnamed client");
    }
}
