//! The REST API served on the daemon's unix socket.

mod resources;
pub(crate) mod routes;
mod settings;
mod terminal;
mod workloads;

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use ownlab_api::Manifest;
use ownlab_api::api::{ApplyRequest, DaemonInfo, ErrorBody, S3Credentials};
use ownlab_api::auth::{Level, WhoAmI};
use ownlab_api::name::Name;

use crate::daemon::Daemon;
pub(crate) use resources::refuse_if_used;
use resources::{
    create_bucket, create_volume, delete_bucket, delete_secret, delete_volume, get_policy,
    list_buckets, list_secrets, list_trash, list_volumes, parse_policy, purge_trashed,
    restore_trashed, set_policy, set_secret, update_bucket, update_volume,
};
use routes::{Api, Caller, admin, read, write};
pub(crate) use terminal::{bridge_console, console_hub, open_exec};
use terminal::{console, exec, logs};
use workloads::{
    create_workload, delete_workload, get_workload, list_workloads, runs, start_workload,
    stop_workload, trigger, update_workload,
};

pub(crate) type D = State<Arc<Daemon>>;

const GET: Method = Method::GET;
const POST: Method = Method::POST;
const PUT: Method = Method::PUT;
const PATCH: Method = Method::PATCH;
const DELETE: Method = Method::DELETE;
const CREATED: StatusCode = StatusCode::CREATED;
const ACCEPTED: StatusCode = StatusCode::ACCEPTED;
const SWITCHING_PROTOCOLS: StatusCode = StatusCode::SWITCHING_PROTOCOLS;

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
    pub(crate) fn forbidden(msg: impl Into<String>) -> Self {
        Self(StatusCode::FORBIDDEN, msg.into())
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

/// A workload as the API shows it.
pub(crate) fn workload_view(
    d: &Daemon,
    project: &Name,
    workload: &Name,
) -> R<ownlab_api::api::WorkloadView> {
    let rec = workloads::load_workload(d, project, workload)?;
    Ok(workloads::view(d, project, &rec))
}

const P: &str = "/v1/projects/{project}";

/// Everything the API has, whichever way it is reached.
pub fn routes() -> Api {
    let api = Api::default();
    let api = api
        .route(
            GET,
            "/v1/info",
            read("info", "About the daemon").any_project(),
            info,
        )
        .route(
            GET,
            "/v1/whoami",
            read("whoami", "What the caller may do").any_project(),
            whoami,
        )
        .route(
            GET,
            "/v1/openapi.json",
            read("openapi", "This description of the API").any_project(),
            openapi,
        )
        .route(
            GET,
            "/v1/config",
            read("get_config", "The daemon's settings"),
            settings::show,
        )
        .route(
            PATCH,
            "/v1/config",
            admin(
                "change_config",
                "Change settings by dotted name; null removes one",
            ),
            settings::change,
        )
        .route(
            POST,
            "/v1/restart",
            admin("restart", "Stop every instance and start the daemon again").status(ACCEPTED),
            settings::restart,
        )
        .route(
            GET,
            "/v1/events",
            read("events", "Events, oldest first")
                .any_project()
                .returns::<ownlab_api::status::Event>("application/x-ndjson"),
            events,
        )
        .route(
            GET,
            "/v1/system-log",
            admin("system_log", "ownlab's own log, oldest first")
                .returns::<ownlab_api::status::LogRecord>("application/x-ndjson"),
            crate::syslog::show,
        )
        .route(
            GET,
            "/v1/stats",
            read("stats", "Resource usage of running instances").any_project(),
            stats,
        )
        .route(
            GET,
            "/v1/tailscale",
            read("tailscale", "The daemon's tailnet node"),
            tailscale,
        )
        .route(
            POST,
            "/v1/apply",
            read(
                "apply",
                "Make a project match a manifest (takes write access), or see what would change",
            )
            .any_project(),
            apply,
        )
        .route(
            GET,
            "/v1/s3/credentials",
            admin("s3_credentials", "S3 credentials for every bucket"),
            s3_credentials,
        )
        .route(
            GET,
            "/v1/projects",
            read("list_projects", "Projects that hold anything").any_project(),
            projects,
        )
        .route(
            DELETE,
            P,
            write("delete_project", "Delete an empty project"),
            delete_project,
        )
        .route(
            GET,
            &format!("{P}/export"),
            read("export", "The project as a manifest"),
            export,
        );
    let w = format!("{P}/workloads");
    let api = api
        .route(
            GET,
            &w,
            read("list_workloads", "Workloads and their instances"),
            list_workloads,
        )
        .route(
            POST,
            &w,
            write("create_workload", "Create a workload"),
            create_workload,
        );
    let w = format!("{w}/{{name}}");
    let api = api
        .route(
            GET,
            &w,
            read("get_workload", "A workload and its instances"),
            get_workload,
        )
        .route(
            PUT,
            &w,
            write(
                "update_workload",
                "Replace a workload's spec; instances are replaced if needed",
            ),
            update_workload,
        )
        .route(
            DELETE,
            &w,
            write("delete_workload", "Delete a workload"),
            delete_workload,
        )
        .route(
            POST,
            &format!("{w}/start"),
            write("start_workload", "Start a stopped workload"),
            start_workload,
        )
        .route(
            POST,
            &format!("{w}/stop"),
            write("stop_workload", "Stop a workload"),
            stop_workload,
        )
        .route(
            GET,
            &format!("{w}/logs"),
            read("logs", "An instance's output").returns::<String>("text/plain"),
            logs,
        )
        .route(
            POST,
            &format!("{w}/exec"),
            write(
                "exec",
                "Run a command in an instance, over an upgraded connection",
            )
            .status(SWITCHING_PROTOCOLS),
            exec,
        )
        .route(
            POST,
            &format!("{w}/console"),
            write(
                "console",
                "A VM's serial console, over an upgraded connection",
            )
            .status(SWITCHING_PROTOCOLS),
            console,
        )
        .route(
            GET,
            &format!("{w}/runs"),
            read("list_runs", "A job's runs"),
            runs,
        )
        .route(
            POST,
            &format!("{w}/runs"),
            write("trigger_run", "Run a job now"),
            trigger,
        );
    let api = api
        .route(
            GET,
            &format!("{P}/policy"),
            read("get_policy", "The project's policy"),
            get_policy,
        )
        .route(
            PUT,
            &format!("{P}/policy"),
            write("set_policy", "Replace the project's policy"),
            set_policy,
        )
        .route(
            POST,
            &format!("{P}/policy/parse"),
            read("parse_policy", "Check a policy without saving it"),
            parse_policy,
        );
    let (v, b) = (format!("{P}/volumes"), format!("{P}/buckets"));
    let (v1, b1) = (format!("{v}/{{name}}"), format!("{b}/{{name}}"));
    let api = api
        .route(GET, &v, read("list_volumes", "Volumes"), list_volumes)
        .route(
            POST,
            &v,
            write("create_volume", "Create a volume").status(CREATED),
            create_volume,
        )
        .route(
            PUT,
            &v1,
            write("update_volume", "Grow a volume"),
            update_volume,
        )
        .route(
            DELETE,
            &v1,
            write("delete_volume", "Move a volume to the trash"),
            delete_volume,
        )
        .route(GET, &b, read("list_buckets", "Buckets"), list_buckets)
        .route(
            POST,
            &b,
            write("create_bucket", "Create a bucket").status(CREATED),
            create_bucket,
        )
        .route(
            PUT,
            &b1,
            write("update_bucket", "Change a bucket's quota"),
            update_bucket,
        )
        .route(
            DELETE,
            &b1,
            write("delete_bucket", "Move a bucket to the trash"),
            delete_bucket,
        );
    #[cfg(feature = "os")]
    let api = api.merge(crate::drives::routes());
    let api = api.merge(crate::snapshots::routes());
    let (trash, secrets) = (format!("{P}/trash"), format!("{P}/secrets"));
    api.route(
        GET,
        &trash,
        read("list_trash", "Deleted volumes and buckets"),
        list_trash,
    )
    .route(
        DELETE,
        &format!("{trash}/{{id}}"),
        write("purge_trashed", "Delete a trashed item's data for good"),
        purge_trashed,
    )
    .route(
        POST,
        &format!("{trash}/{{id}}/restore"),
        write("restore_trashed", "Restore a trashed volume or bucket"),
        restore_trashed,
    )
    .route(
        GET,
        &secrets,
        read("list_secrets", "Secrets, without their values"),
        list_secrets,
    )
    .route(
        PUT,
        &format!("{secrets}/{{name}}"),
        write("set_secret", "Set a secret's value"),
        set_secret,
    )
    .route(
        DELETE,
        &format!("{secrets}/{{name}}"),
        write("delete_secret", "Delete a secret"),
        delete_secret,
    )
    .merge(crate::registry::routes())
    .merge(crate::databases::api::routes())
    .merge(crate::web::routes())
}

/// The API's router. What it is served on adds the [`Caller`].
pub fn router(d: Arc<Daemon>) -> Router {
    routes()
        .into_router()
        .layer(axum::middleware::from_fn(json_errors))
        .with_state(d)
}

/// The API's `OpenAPI` description.
async fn openapi() -> Json<serde_json::Value> {
    static DOC: std::sync::LazyLock<serde_json::Value> =
        std::sync::LazyLock::new(|| routes().openapi());
    Json(DOC.clone())
}

async fn whoami(Extension(caller): Extension<Caller>) -> Json<WhoAmI> {
    Json(WhoAmI {
        client: caller.client,
        scope: caller.scope,
    })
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
        drives: crate::drives::available(),
    })
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct EventParams {
    /// Only this project (all projects if omitted).
    project: Option<String>,
    #[serde(default)]
    follow: bool,
    /// How many past events to send first.
    tail: Option<usize>,
}

/// Events as newline-delimited JSON.
async fn events(
    State(d): D,
    Extension(caller): Extension<Caller>,
    Query(q): Query<EventParams>,
) -> R<Response> {
    let project = q.project.as_deref().map(name).transpose()?;
    let wanted =
        move |p: &Name| project.as_ref().is_none_or(|only| only == p) && caller.scope.in_project(p);
    let (recent, rx) = d.events.subscribe();
    let mut past: Vec<_> = recent.into_iter().filter(|e| wanted(&e.project)).collect();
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
        let wanted = wanted.clone();
        async move {
            loop {
                match rx.recv().await {
                    Ok(e) if wanted(&e.project) => {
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

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct StatsParams {
    project: Option<String>,
}

async fn stats(
    State(d): D,
    Extension(caller): Extension<Caller>,
    Query(q): Query<StatsParams>,
) -> R<Json<Vec<ownlab_api::status::InstanceStats>>> {
    let project = q.project.as_deref().map(name).transpose()?;
    let mut stats = crate::stats::collect(&d, project.as_ref()).await;
    stats.retain(|s| caller.scope.in_project(&s.project));
    Ok(Json(stats))
}

/// The API as the daemon's socket serves it: to the host's user, who may
/// do anything, and with what must stay with whoever is on the host.
pub fn socket(d: Arc<Daemon>) -> Router {
    router(d.clone()).layer(Extension(Caller::OWNER)).route(
        "/v1/web/passkeys",
        axum::routing::delete(reset_passkeys).with_state(d),
    )
}

/// Remove every web console passkey (`ownlab web reset`): the next visitor
/// registers theirs.
async fn reset_passkeys(State(d): D) -> R<Json<serde_json::Value>> {
    let removed = d.web_auth.reset()?;
    tracing::info!(removed, "web: removed every passkey");
    Ok(Json(serde_json::json!({ "removed": removed })))
}

/// Every project with at least one resource.
async fn projects(State(d): D, Extension(caller): Extension<Caller>) -> R<Json<Vec<Name>>> {
    let mut projects = d.store.projects()?;
    projects.retain(|p| caller.scope.in_project(p));
    Ok(Json(projects))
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
        d.cfg.snapshots_dir().join(project.as_str()),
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
        (p.snapshots.len(), "snapshot"),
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
    Extension(caller): Extension<Caller>,
    Json(req): Json<ApplyRequest>,
) -> R<Json<ownlab_api::api::ApplyResponse>> {
    if !req.dry_run {
        caller.need(Level::Write)?;
    }
    let project = &req.manifest.project;
    if !caller.scope.in_project(project) {
        return Err(ApiError::forbidden(format!(
            "this client wasn't given access to the project `{project}`"
        )));
    }
    let current = d.store.load_project(project)?;
    for w in &req.manifest.workloads {
        workloads::check_host_image(&caller, w, current.workloads.get(&w.name))?;
    }
    Ok(Json(crate::apply::apply(&d, req).await?))
}

async fn export(State(d): D, Path(project): Path<String>) -> R<Json<Manifest>> {
    let project = name(&project)?;
    Ok(Json(d.store.load_project(&project)?.to_manifest(&project)))
}

#[cfg(test)]
mod left_tests {
    use serde_json::json;

    /// The model is `proofs/Ownlab/Small.lean`.
    #[test]
    fn a_project_stays_while_something_is_in_it() {
        let at = "2026-01-01T00:00:00Z";
        for line in include_str!("../testdata/left.txt").lines().skip(2) {
            let (items, want) = line
                .split_once(": ")
                .unwrap_or((&line[..line.len() - 1], ""));
            let mut p = crate::store::Project::default();
            let mut backups = 0;
            let items = items.split(' ').filter(|i| *i != "none");
            for (n, item) in items.enumerate() {
                let kind = item.trim_end_matches('+');
                let database = item.ends_with('+').then_some("db");
                let name = format!("x{n}");
                let key = name.parse().unwrap();
                let workload = json!({ "name": name, "kind": "container", "image": "x" });
                let volume = json!({ "name": name, "size": "1GiB" });
                match kind {
                    "workload" => {
                        let spec = serde_json::from_value(workload).unwrap();
                        let origin = ownlab_api::api::Origin::Cli;
                        let mut rec = crate::store::WorkloadRecord::new(spec, origin);
                        rec.database = database.map(|d| d.parse().unwrap());
                        p.workloads.insert(key, rec);
                    }
                    "database" => {
                        let rec = json!({ "spec": { "name": name, "engine": "postgres" }, "origin": "cli" });
                        p.databases
                            .insert(key, serde_json::from_value(rec).unwrap());
                    }
                    "volume" => {
                        let rec = json!({ "spec": volume, "origin": "cli", "database": database });
                        p.volumes.insert(key, serde_json::from_value(rec).unwrap());
                    }
                    "bucket" => {
                        let rec = json!({ "spec": { "name": name }, "origin": "cli" });
                        p.buckets.insert(key, serde_json::from_value(rec).unwrap());
                    }
                    "secret" => {
                        let rec = json!({ "value": "x", "updated_at": at, "origin": "cli", "database": database });
                        p.secrets.insert(key, serde_json::from_value(rec).unwrap());
                    }
                    "trashed-item" => {
                        let size = bytesize::ByteSize::gib(1);
                        let spec = ownlab_api::resource::VolumeSpec {
                            name: key,
                            size,
                            drive: None,
                        };
                        let rec = crate::store::TrashRecord {
                            resource: ownlab_api::api::TrashedResource::Volume(spec),
                            deleted_at: time::OffsetDateTime::UNIX_EPOCH,
                            deleted_by: ownlab_api::api::Origin::Cli,
                            at: None,
                            from: None,
                        };
                        p.trash.insert(name, rec);
                    }
                    "snapshot" => {
                        let rec = json!({
                            "spec": workload, "instance": "x-1", "created_at": at, "volumes": [],
                            "host": "", "addresses": [], "bytes": 0,
                        });
                        p.snapshots
                            .insert(key, serde_json::from_value(rec).unwrap());
                    }
                    "database-backup" => backups += 1,
                    other => panic!("{other}"),
                }
            }
            assert_eq!(super::left_in(&p, backups).join(", "), want, "{line}");
        }
    }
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

#[cfg(test)]
mod openapi_tests {
    /// `openapi.json`, which the web console's types are generated from, is
    /// checked in: this keeps it current. It has every feature's routes.
    #[cfg(feature = "os")]
    #[test]
    fn the_description_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../openapi.json");
        let now = serde_json::to_string_pretty(&super::routes().openapi()).unwrap() + "\n";
        if std::env::var_os("UPDATE_OPENAPI").is_some() {
            std::fs::write(path, &now).unwrap();
        }
        let checked_in = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            checked_in == now,
            "openapi.json is out of date: run `just openapi` and commit the result"
        );
    }
}
