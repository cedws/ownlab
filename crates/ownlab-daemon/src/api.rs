//! The REST API served on the daemon's unix socket.

mod resources;
mod settings;
mod terminal;
mod workloads;

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use bytes::Bytes;
use ownlab_api::Manifest;
use ownlab_api::api::{ApplyRequest, DaemonInfo, ErrorBody, S3Credentials};
use ownlab_api::name::Name;

use crate::daemon::Daemon;
pub(crate) use resources::refuse_if_used;
use resources::{
    create_bucket, create_volume, delete_bucket, delete_secret, delete_volume, get_policy,
    list_buckets, list_secrets, list_trash, list_volumes, parse_policy, purge_trashed,
    restore_trashed, set_policy, set_secret, update_bucket, update_volume,
};
pub(crate) use terminal::{bridge_console, console_hub, open_exec};
use terminal::{console, exec, logs};
use workloads::{
    create_workload, delete_workload, get_workload, list_workloads, runs, start_workload,
    stop_workload, trigger, update_workload,
};

type D = State<Arc<Daemon>>;

/// Marks an error as 409 Conflict.
#[derive(Debug)]
pub(crate) struct ConflictError(pub(crate) String);
impl std::fmt::Display for ConflictError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ConflictError {}

/// Marks an error as 404.
#[derive(Debug)]
pub(crate) struct NotFoundError(pub(crate) String);
impl std::fmt::Display for NotFoundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} not found", self.0)
    }
}
impl std::error::Error for NotFoundError {}

/// An error with an HTTP status.
#[derive(Debug)]
pub struct ApiError(StatusCode, String);

impl ApiError {
    pub(crate) fn not_found(what: impl std::fmt::Display) -> Self {
        Self(StatusCode::NOT_FOUND, format!("{what} not found"))
    }
    pub(crate) fn conflict(msg: impl Into<String>) -> Self {
        Self(StatusCode::CONFLICT, msg.into())
    }
    pub(crate) fn bad(msg: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, msg.into())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        if let Some(c) = e.downcast_ref::<ConflictError>() {
            return Self::conflict(c.0.clone());
        }
        if e.downcast_ref::<NotFoundError>().is_some() {
            return Self(StatusCode::NOT_FOUND, e.to_string());
        }
        let status = if e.downcast_ref::<ownlab_api::Error>().is_some() {
            StatusCode::UNPROCESSABLE_ENTITY
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        Self(status, format!("{e:#}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(ErrorBody { error: self.1 })).into_response()
    }
}

pub(crate) type R<T> = Result<T, ApiError>;

pub(crate) fn name(s: &str) -> R<Name> {
    s.parse()
        .map_err(|e: ownlab_api::name::InvalidName| ApiError::bad(e.to_string()))
}

pub fn router(d: Arc<Daemon>) -> Router {
    let p = "/v1/projects/{project}";
    Router::new()
        .route("/v1/info", get(info))
        .route("/v1/config", get(settings::show).patch(settings::change))
        .route("/v1/restart", post(settings::restart))
        .route("/v1/projects", get(projects))
        .route(p, axum::routing::delete(delete_project))
        .route("/v1/events", get(events))
        .route("/v1/stats", get(stats))
        .route("/v1/tailscale", get(tailscale))
        .route("/v1/apply", post(apply))
        .route("/v1/s3/credentials", get(s3_credentials))
        .route(&format!("{p}/export"), get(export))
        .route(
            &format!("{p}/workloads"),
            get(list_workloads).post(create_workload),
        )
        .route(
            &format!("{p}/workloads/{{name}}"),
            get(get_workload)
                .put(update_workload)
                .delete(delete_workload),
        )
        .route(
            &format!("{p}/workloads/{{name}}/start"),
            post(start_workload),
        )
        .route(&format!("{p}/workloads/{{name}}/stop"), post(stop_workload))
        .route(&format!("{p}/workloads/{{name}}/logs"), get(logs))
        .route(&format!("{p}/workloads/{{name}}/exec"), post(exec))
        .route(&format!("{p}/workloads/{{name}}/console"), post(console))
        .route(
            &format!("{p}/workloads/{{name}}/runs"),
            get(runs).post(trigger),
        )
        .route(&format!("{p}/policy"), get(get_policy).put(set_policy))
        .route(&format!("{p}/policy/parse"), post(parse_policy))
        .route(
            &format!("{p}/volumes"),
            get(list_volumes).post(create_volume),
        )
        .route(
            &format!("{p}/volumes/{{name}}"),
            put(update_volume).delete(delete_volume),
        )
        .route(
            &format!("{p}/buckets"),
            get(list_buckets).post(create_bucket),
        )
        .route(
            &format!("{p}/buckets/{{name}}"),
            put(update_bucket).delete(delete_bucket),
        )
        .route(&format!("{p}/trash"), get(list_trash))
        .route(
            &format!("{p}/trash/{{id}}"),
            axum::routing::delete(purge_trashed),
        )
        .route(&format!("{p}/trash/{{id}}/restore"), post(restore_trashed))
        .merge(crate::registry::routes())
        .merge(crate::databases::api::routes())
        .route(&format!("{p}/secrets"), get(list_secrets))
        .route(
            &format!("{p}/secrets/{{name}}"),
            put(set_secret).delete(delete_secret),
        )
        .layer(axum::middleware::from_fn(json_errors))
        .with_state(d)
}

/// Turn axum's plain-text rejections (a body or query that doesn't
/// deserialize) into the API's JSON errors, worded for people: clients show
/// `error` as it is.
async fn json_errors(req: Request, next: axum::middleware::Next) -> Response {
    let res = next.run(req).await;
    let plain = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/plain"));
    if !res.status().is_client_error() || !plain {
        return res;
    }
    let status = res.status();
    let Ok(body) = axum::body::to_bytes(res.into_body(), 64 << 10).await else {
        return ApiError(status, "invalid request".into()).into_response();
    };
    ApiError(status, rejection_message(&String::from_utf8_lossy(&body))).into_response()
}

/// `Failed to deserialize the JSON body into the target type: name: name
/// `1` must start with a lowercase letter at line 1 column 13` -> `name `1`
/// must start with a lowercase letter`.
fn rejection_message(raw: &str) -> String {
    let mut m = raw.trim();
    for prefix in [
        "Failed to deserialize the JSON body into the target type: ",
        "Failed to parse the request body as JSON: ",
        "Failed to deserialize query string: ",
    ] {
        if let Some(rest) = m.strip_prefix(prefix) {
            m = rest;
        }
    }
    // serde_json's position: meaningless to someone who filled in a form.
    if let Some((rest, pos)) = m.rsplit_once(" at line ")
        && pos.split_once(" column ").is_some_and(|(l, c)| {
            l.chars().all(|ch| ch.is_ascii_digit()) && c.chars().all(|ch| ch.is_ascii_digit())
        })
    {
        m = rest;
    }
    // `field: message`: keep the field unless the message names it.
    if let Some((path, msg)) = m.split_once(": ")
        && !path.contains(' ')
    {
        let field = path.rsplit('.').next().unwrap_or(path);
        if msg.starts_with(field) {
            return msg.to_owned();
        }
    }
    m.to_owned()
}

async fn info(State(d): D) -> Json<DaemonInfo> {
    Json(DaemonInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        data_dir: d.cfg.data_dir.display().to_string(),
        issuer: d.signer.issuer().to_owned(),
        s3_endpoint: s3_endpoint(&d),
        arch: std::env::consts::ARCH.into(),
    })
}

#[derive(Debug, serde::Deserialize)]
struct EventParams {
    /// Only this project (all projects if omitted).
    project: Option<String>,
    #[serde(default)]
    follow: bool,
    /// How many past events to send first.
    tail: Option<usize>,
}

/// Events as newline-delimited JSON.
async fn events(State(d): D, Query(q): Query<EventParams>) -> R<Response> {
    let project = q.project.as_deref().map(name).transpose()?;
    let (recent, rx) = d.events.subscribe();
    let keep = |e: &ownlab_api::status::Event| project.as_ref().is_none_or(|p| *p == e.project);
    let mut past: Vec<_> = recent.into_iter().filter(|e| keep(e)).collect();
    if let Some(n) = q.tail {
        past.drain(..past.len().saturating_sub(n));
    }
    let line = |e: &ownlab_api::status::Event| {
        let mut v = serde_json::to_vec(e).unwrap_or_default();
        v.push(b'\n');
        Bytes::from(v)
    };
    let past: Vec<Result<Bytes, std::io::Error>> = past.iter().map(|e| Ok(line(e))).collect();
    let past = futures_util::stream::iter(past);
    if !q.follow {
        return Ok(Body::from_stream(past).into_response());
    }
    let live = futures_util::stream::unfold(rx, move |mut rx| {
        let project = project.clone();
        async move {
            loop {
                match rx.recv().await {
                    Ok(e) if project.as_ref().is_none_or(|p| *p == e.project) => {
                        return Some((Ok(line(&e)), rx));
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        }
    });
    Ok(Body::from_stream(futures_util::StreamExt::chain(past, live)).into_response())
}

#[derive(Debug, serde::Deserialize)]
struct StatsParams {
    project: Option<String>,
}

async fn stats(
    State(d): D,
    Query(q): Query<StatsParams>,
) -> R<Json<Vec<ownlab_api::status::InstanceStats>>> {
    let project = q.project.as_deref().map(name).transpose()?;
    Ok(Json(crate::stats::collect(&d, project.as_ref()).await))
}

/// Routes only the daemon's socket serves (not the web console): what must
/// stay with whoever is on the host.
pub fn socket_only(d: Arc<Daemon>) -> Router {
    Router::new()
        .route("/v1/web/passkeys", axum::routing::delete(reset_passkeys))
        .with_state(d)
}

/// Remove every web console passkey (`ownlab web reset`): the next visitor
/// registers theirs.
async fn reset_passkeys(State(d): D) -> R<Json<serde_json::Value>> {
    let removed = d.web_auth.reset()?;
    tracing::info!(removed, "web: removed every passkey");
    Ok(Json(serde_json::json!({ "removed": removed })))
}

/// Every project with at least one resource.
async fn projects(State(d): D) -> R<Json<Vec<Name>>> {
    Ok(Json(d.store.projects()?))
}

/// Delete an empty project. Refused while it holds anything, its trash and
/// its databases' backups included: deleting data is left to the deletes
/// that say what they delete. What is left of it is cleared: job history,
/// logs, and its (empty) data directories.
async fn delete_project(State(d): D, Path(project): Path<String>) -> R<StatusCode> {
    let project = name(&project)?;
    let _guard = d.write_lock.lock().await;
    let p = d.store.load_project(&project)?;
    let left = left_in(&p, d.store.backups(&project)?.len());
    if !left.is_empty() {
        return Err(ApiError::conflict(format!(
            "project `{project}` still has {}; delete them first",
            left.join(", ")
        )));
    }
    if d.rt()
        .instances
        .values()
        .any(|i| i.live() && i.status.project == project)
    {
        return Err(ApiError::conflict(format!(
            "project `{project}` still has instances stopping; try again shortly"
        )));
    }
    // What the daemon made for it, and its policy.
    d.store
        .save_project(&project, &p, &crate::store::Project::default())?;
    d.store.delete_project_rest(&project)?;
    let data = &d.cfg.data_dir;
    // Logs and VM disks of deleted workloads are of no use now.
    for dir in ["logs", "vms"] {
        remove_dir(&data.join(dir).join(project.as_str()), true);
    }
    d.rt()
        .leases
        .retain(|file, _| !file.starts_with(d.cfg.vms_dir().join(project.as_str())));
    // Data directories only go if empty: anything in one the store doesn't
    // know about is kept, not deleted.
    for dir in [
        d.cfg.volumes_dir().join(project.as_str()).join(".trash"),
        d.cfg.volumes_dir().join(project.as_str()),
        d.cfg.buckets_dir().join(".trash").join(project.as_str()),
        d.cfg.buckets_dir().join(project.as_str()),
        data.join("backups").join(project.as_str()),
    ] {
        remove_dir(&dir, false);
    }
    d.events.emit(crate::events::event(
        &project,
        "project",
        project.as_str(),
        None,
        "deleted",
        None,
    ));
    tracing::info!(%project, "project deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// What keeps a project from being deleted, e.g. `["2 workloads", "1 network"]`.
fn left_in(p: &crate::store::Project, backups: usize) -> Vec<String> {
    [
        (
            p.workloads
                .values()
                .filter(|w| w.database.is_none())
                .count(),
            "workload",
        ),
        (p.databases.len(), "database"),
        (
            p.volumes.values().filter(|v| v.database.is_none()).count(),
            "volume",
        ),
        (p.buckets.len(), "bucket"),
        (
            p.secrets.values().filter(|s| s.database.is_none()).count(),
            "secret",
        ),
        (p.trash.len(), "trashed item"),
        (backups, "database backup"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, what)| format!("{n} {what}{}", if n == 1 { "" } else { "s" }))
    .collect()
}

fn remove_dir(dir: &std::path::Path, recursive: bool) {
    let res = if recursive {
        std::fs::remove_dir_all(dir)
    } else {
        std::fs::remove_dir(dir)
    };
    match res {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(dir = %dir.display(), "leaving project directory: {e}"),
    }
}

async fn tailscale(State(d): D) -> Json<ownlab_api::status::TailscaleStatus> {
    Json(
        d.tailscale
            .as_ref()
            .map(crate::tailscale::Tailscale::status)
            .unwrap_or_default(),
    )
}

/// S3 for operators: served on the tailnet only, never on the host.
fn s3_endpoint(d: &Daemon) -> Option<String> {
    d.tailscale
        .as_ref()
        .and_then(crate::tailscale::Tailscale::s3_endpoint)
}

async fn s3_credentials(State(d): D) -> R<Json<S3Credentials>> {
    let endpoint = s3_endpoint(&d).ok_or_else(|| {
        ApiError::conflict(
            "S3 is served on the tailnet only, and isn't yet: it needs `[tailscale]` on, \
             the node logged in with HTTPS certificates, and `s3_port` not 0",
        )
    })?;
    Ok(Json(S3Credentials {
        access_key_id: d.admin.access_key.clone(),
        secret_access_key: d.admin.secret_key.clone(),
        token: None,
        expiration: None,
        endpoint,
        region: ownlab_s3::REGION.into(),
    }))
}

async fn apply(
    State(d): D,
    Json(req): Json<ApplyRequest>,
) -> R<Json<ownlab_api::api::ApplyResponse>> {
    Ok(Json(crate::apply::apply(&d, req).await?))
}

async fn export(State(d): D, Path(project): Path<String>) -> R<Json<Manifest>> {
    let project = name(&project)?;
    Ok(Json(d.store.load_project(&project)?.to_manifest(&project)))
}

#[cfg(test)]
mod rejection_tests {
    use super::rejection_message;

    #[test]
    fn rejections_read_well() {
        assert_eq!(
            rejection_message(
                "Failed to deserialize the JSON body into the target type: name: name `123` must \
                 start with a lowercase letter at line 1 column 13"
            ),
            "name `123` must start with a lowercase letter"
        );
        assert_eq!(
            rejection_message(
                "Failed to deserialize the JSON body into the target type: memory: invalid size \
                 at line 1 column 40"
            ),
            "memory: invalid size"
        );
        assert_eq!(
            rejection_message(
                "Failed to deserialize the JSON body into the target type: missing field `name` at line 1 column 2"
            ),
            "missing field `name`"
        );
    }
}
