//! The REST API served on the daemon's unix socket.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use bytes::Bytes;
use hyper_util::rt::TokioIo;
use ownlab_api::Manifest;
use ownlab_api::api::{
    ApplyRequest, BucketView, DaemonInfo, ErrorBody, ExecParams, JobRun, LogParams, NetworkView,
    Origin, RestoreRequest, RunTrigger, S3Credentials, SecretValue, SecretView, TrashedView,
    VolumeView, WorkloadPatch, WorkloadView,
};
use ownlab_api::guest::AgentRequest;
use ownlab_api::name::Name;
use ownlab_api::resource::{BucketSpec, NetworkSpec, VolumeSpec, WorkloadKind, WorkloadSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::daemon::Daemon;
use crate::store::{BucketRecord, NetworkRecord, SecretRecord, VolumeRecord, WorkloadRecord};

type D = State<Arc<Daemon>>;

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

fn name(s: &str) -> R<Name> {
    s.parse()
        .map_err(|e: ownlab_api::name::InvalidName| ApiError::bad(e.to_string()))
}

pub fn router(d: Arc<Daemon>) -> Router {
    let p = "/v1/projects/{project}";
    Router::new()
        .route("/v1/info", get(info))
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
                .delete(delete_workload)
                .patch(patch_workload),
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
        .route(
            &format!("{p}/networks"),
            get(list_networks).post(create_network),
        )
        .route(
            &format!("{p}/networks/{{name}}"),
            axum::routing::delete(delete_network),
        )
        .route(
            &format!("{p}/volumes"),
            get(list_volumes).post(create_volume),
        )
        .route(
            &format!("{p}/volumes/{{name}}"),
            axum::routing::delete(delete_volume),
        )
        .route(
            &format!("{p}/buckets"),
            get(list_buckets).post(create_bucket),
        )
        .route(
            &format!("{p}/buckets/{{name}}"),
            axum::routing::delete(delete_bucket),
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
        s3_endpoint: (d.cfg.s3_port() != 0).then(|| s3_endpoint(&d)),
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
    d.store.delete_project_rest(&project)?;
    let data = &d.cfg.data_dir;
    // Logs and VM disks of deleted workloads are of no use now.
    for dir in ["logs", "vms"] {
        remove_dir(&data.join(dir).join(project.as_str()), true);
    }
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
        (p.networks.len(), "network"),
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

fn s3_endpoint(d: &Daemon) -> String {
    format!(
        "http://{}",
        std::net::SocketAddr::new(d.cfg.default_bind(), d.cfg.s3_port())
    )
}

async fn s3_credentials(State(d): D) -> Json<S3Credentials> {
    Json(S3Credentials {
        access_key_id: d.admin.access_key.clone(),
        secret_access_key: d.admin.secret_key.clone(),
        token: None,
        expiration: None,
        endpoint: s3_endpoint(&d),
        region: ownlab_s3::REGION.into(),
    })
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

// ---------------------------------------------------------------------------
// Workloads
// ---------------------------------------------------------------------------

fn view(d: &Daemon, project: &Name, rec: &WorkloadRecord) -> WorkloadView {
    WorkloadView {
        project: project.clone(),
        spec: rec.spec.clone(),
        stopped: rec.stopped,
        completed: rec.completed == Some(rec.generation),
        origin: rec.origin,
        database: rec.database.clone(),
        instances: d.instances_of(project, &rec.spec.name),
        next_run: if rec.spec.is_job() && !rec.stopped {
            crate::sched::next_run(d, project, &rec.spec.name)
        } else {
            None
        },
        warnings: {
            let mut w = d.port_warnings(&rec.spec);
            if let Some(e) = d
                .rt()
                .start_errors
                .get(&(project.clone(), rec.spec.name.clone()))
            {
                w.push(format!("a replica cannot start: {e}"));
            }
            w
        },
    }
}

fn load_workload(d: &Daemon, project: &Name, wname: &Name) -> R<WorkloadRecord> {
    d.store
        .load_project(project)?
        .workloads
        .get(wname)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("workload `{wname}`")))
}

async fn list_workloads(State(d): D, Path(project): Path<String>) -> R<Json<Vec<WorkloadView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    Ok(Json(
        p.workloads
            .values()
            .map(|w| view(&d, &project, w))
            .collect(),
    ))
}

async fn get_workload(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
) -> R<Json<WorkloadView>> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    let rec = load_workload(&d, &project, &wname)?;
    Ok(Json(view(&d, &project, &rec)))
}

async fn create_workload(
    State(d): D,
    Path(project): Path<String>,
    Json(spec): Json<WorkloadSpec>,
) -> R<Json<WorkloadView>> {
    let project = name(&project)?;
    let wname = spec.name.clone();
    // Say so now, not on the first boot, when a VM's local image is missing.
    if spec.kind == WorkloadKind::Vm
        && !spec.image.starts_with("http://")
        && !spec.image.starts_with("https://")
        && !std::path::Path::new(&spec.image).is_file()
    {
        return Err(ApiError::bad(if spec.image.starts_with('/') {
            format!("no disk image file `{}` on the daemon's host", spec.image)
        } else {
            format!(
                "`{}` is not a disk image: a VM boots a raw or qcow2 cloud disk image, given \
                 as an http(s) URL or the absolute path of a file on the daemon's host, not a \
                 container image",
                spec.image
            )
        }));
    }
    d.mutate(&project, |p| {
        if p.workloads.contains_key(&spec.name) {
            anyhow::bail!(ConflictError(format!(
                "workload `{}` already exists",
                spec.name
            )));
        }
        p.workloads.insert(
            spec.name.clone(),
            WorkloadRecord {
                spec,
                stopped: false,
                origin: Origin::Cli,
                generation: 1,
                completed: None,
                database: None,
            },
        );
        Ok(())
    })
    .await
    .map_err(conflict_or)?;
    let rec = load_workload(&d, &project, &wname)?;
    Ok(Json(view(&d, &project, &rec)))
}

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

pub(crate) fn conflict_or(e: anyhow::Error) -> ApiError {
    if let Some(c) = e.downcast_ref::<ConflictError>() {
        return ApiError::conflict(c.0.clone());
    }
    if e.downcast_ref::<NotFoundError>().is_some() {
        return ApiError(StatusCode::NOT_FOUND, e.to_string());
    }
    e.into()
}

async fn delete_workload(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
) -> R<StatusCode> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    d.mutate(&project, |p| {
        refuse_if_database(
            p.workloads.get(&wname).and_then(|w| w.database.as_ref()),
            "workload",
            &wname,
        )?;
        let removed = p
            .workloads
            .remove(&wname)
            .ok_or_else(|| NotFoundError(format!("workload `{wname}`")))?;
        // Rules that lead to it would dangle; say which, and how to drop them.
        let rules: Vec<String> = p
            .workloads
            .values()
            .flat_map(|w| {
                w.spec.allow.iter().filter(|r| r.to == wname).map(|r| {
                    let net = w
                        .spec
                        .networks
                        .iter()
                        .find(|n| removed.spec.networks.contains(n))
                        .map_or("<network>", |n| n.as_str());
                    format!(
                        "  ownlab network deny {net} {} {wname}:{}",
                        w.spec.name, r.port
                    )
                })
            })
            .collect();
        if !rules.is_empty() {
            anyhow::bail!(
                "other workloads have allow rules to `{wname}`; remove them first:\n{}",
                rules.join("\n")
            );
        }
        Ok(())
    })
    .await
    .map_err(conflict_or)?;
    workload_deleted(&d, &project, &wname)?;
    Ok(StatusCode::NO_CONTENT)
}

/// After a workload is deleted from the store: disown its instances (the
/// reconciler stops them), forget its runs, and remove its files once the
/// instances are gone. Call it before answering, so a workload recreated
/// under the same name never adopts the old instances.
pub(crate) fn workload_deleted(
    d: &Arc<Daemon>,
    project: &Name,
    wname: &Name,
) -> anyhow::Result<()> {
    for i in d.rt().instances.values_mut() {
        if i.status.project == *project && i.status.workload == *wname {
            i.orphaned = true;
        }
    }
    d.reconcile.notify_one();
    d.store.delete_runs(project, wname)?;
    tokio::spawn(remove_workload_files(
        d.clone(),
        project.clone(),
        wname.clone(),
    ));
    Ok(())
}

/// Remove a deleted workload's VM disks and logs once its instances are
/// gone. Nothing is removed if a workload of the same name was created in
/// the meantime: the files are then its files. (Disks left behind this way
/// or by a daemon restart are collected at startup.)
async fn remove_workload_files(d: Arc<Daemon>, project: Name, wname: Name) {
    let of_workload =
        |i: &crate::daemon::Instance| i.status.project == project && i.status.workload == wname;
    // Wait for the instances that existed at deletion, not for instances a
    // recreated workload may start later.
    let instances: Vec<String> = d
        .rt()
        .instances
        .values()
        .filter(|i| of_workload(i))
        .map(|i| i.status.name.clone())
        .collect();
    loop {
        let running = {
            let rt = d.rt();
            instances.iter().any(|n| {
                rt.instances
                    .get(n)
                    .is_some_and(|i| i.live() && of_workload(i))
            })
        };
        if !running {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Recreating the workload goes through the same lock.
    let _guard = d.write_lock.lock().await;
    let recreated = d
        .store
        .load_project(&project)
        .map(|p| p.workloads.contains_key(&wname));
    if !matches!(recreated, Ok(false)) {
        return;
    }
    let _ = tokio::fs::remove_dir_all(d.cfg.vm_dir(project.as_str(), wname.as_str())).await;
    let _ = tokio::fs::remove_dir_all(
        d.cfg
            .data_dir
            .join("logs")
            .join(project.as_str())
            .join(wname.as_str()),
    )
    .await;
}

async fn start_workload(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
) -> R<StatusCode> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    d.mutate(&project, |p| {
        let w = p
            .workloads
            .get_mut(&wname)
            .ok_or_else(|| NotFoundError(format!("workload `{wname}`")))?;
        w.stopped = false;
        w.completed = None;
        Ok(())
    })
    .await
    .map_err(conflict_or)?;
    // Forget finished service instances so the reconciler starts fresh ones.
    d.rt().instances.retain(|_, i| {
        !(i.finished
            && i.run_id.is_none()
            && i.status.project == project
            && i.status.workload == wname)
    });
    d.reconcile.notify_one();
    Ok(StatusCode::NO_CONTENT)
}

async fn stop_workload(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
) -> R<StatusCode> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    d.mutate(&project, |p| {
        let w = p
            .workloads
            .get_mut(&wname)
            .ok_or_else(|| NotFoundError(format!("workload `{wname}`")))?;
        w.stopped = true;
        Ok(())
    })
    .await
    .map_err(conflict_or)?;
    let names: Vec<String> = d
        .rt()
        .instances
        .values()
        .filter(|i| i.live() && i.belongs_to(&project, &wname))
        .map(|i| i.status.name.clone())
        .collect();
    for n in names {
        d.request_stop(&n);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn patch_workload(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
    Json(patch): Json<WorkloadPatch>,
) -> R<Json<WorkloadView>> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    d.mutate(&project, |p| {
        let w = p
            .workloads
            .get_mut(&wname)
            .ok_or_else(|| NotFoundError(format!("workload `{wname}`")))?;
        refuse_if_database(w.database.as_ref(), "workload", &wname)?;
        let s = &mut w.spec;
        match patch {
            WorkloadPatch::AddEgress { rule } => {
                if !s.egress.contains(&rule) {
                    s.egress.push(rule);
                }
            }
            WorkloadPatch::RemoveEgress { rule } => {
                let before = s.egress.len();
                s.egress.retain(|r| *r != rule);
                if s.egress.len() == before {
                    anyhow::bail!(NotFoundError(format!("egress rule {rule}")));
                }
            }
            WorkloadPatch::AddAllow { rule } => {
                if !s.allow.contains(&rule) {
                    s.allow.push(rule);
                }
            }
            WorkloadPatch::RemoveAllow { rule } => {
                let before = s.allow.len();
                s.allow.retain(|r| *r != rule);
                if s.allow.len() == before {
                    anyhow::bail!(NotFoundError(format!(
                        "allow rule to {} port {}",
                        rule.to, rule.port
                    )));
                }
            }
            WorkloadPatch::GrantBucket { grant } => {
                s.buckets.retain(|g| g.bucket != grant.bucket);
                s.buckets.push(grant);
            }
            WorkloadPatch::RevokeBucket { bucket } => {
                let before = s.buckets.len();
                s.buckets.retain(|g| g.bucket != bucket);
                if s.buckets.len() == before {
                    anyhow::bail!(NotFoundError(format!("grant on bucket `{bucket}`")));
                }
            }
            WorkloadPatch::AddTailnet { port } => {
                if !s.tailnet.contains(&port) {
                    s.tailnet.push(port);
                }
            }
            WorkloadPatch::RemoveTailnet { port } => {
                let before = s.tailnet.len();
                s.tailnet.retain(|p| *p != port);
                if s.tailnet.len() == before {
                    anyhow::bail!(NotFoundError(format!("tailnet port {port}")));
                }
            }
        }
        // Policy changes apply live; they don't restart instances.
        w.origin = Origin::Cli;
        Ok(())
    })
    .await
    .map_err(conflict_or)?;
    crate::network::refresh(&d).await;
    let rec = load_workload(&d, &project, &wname)?;
    Ok(Json(view(&d, &project, &rec)))
}

// ---------------------------------------------------------------------------
// Logs, exec, console
// ---------------------------------------------------------------------------

/// The most recent instance whose logs are kept, other than `current`.
fn previous_instance(workload_logs: &std::path::Path, current: Option<&str>) -> Option<String> {
    std::fs::read_dir(workload_logs)
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_str() != current)
        .filter_map(|e| {
            let modified = std::fs::metadata(e.path().join("console.log"))
                .or_else(|_| e.metadata())
                .ok()?
                .modified()
                .ok()?;
            Some((modified, e.file_name().into_string().ok()?))
        })
        .max()
        .map(|(_, name)| name)
}

/// Pick the instance a command refers to: the named one, or the newest
/// (preferring live instances).
fn pick_instance(
    d: &Daemon,
    project: &Name,
    wname: &Name,
    wanted: Option<&str>,
) -> Option<(String, bool)> {
    let rt = d.rt();
    let mut candidates: Vec<_> = rt
        .instances
        .values()
        .filter(|i| i.belongs_to(project, wname))
        .filter(|i| wanted.is_none_or(|w| w == i.status.name))
        .collect();
    candidates.sort_by_key(|i| (i.live(), i.status.id));
    candidates.last().map(|i| (i.status.name.clone(), i.live()))
}

async fn logs(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
    Query(q): Query<LogParams>,
) -> R<Response> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    load_workload(&d, &project, &wname)?;

    let workload_logs = d
        .cfg
        .data_dir
        .join("logs")
        .join(project.as_str())
        .join(wname.as_str());
    if q.previous {
        let current = pick_instance(&d, &project, &wname, None).map(|(n, _)| n);
        let Some(instance) = previous_instance(&workload_logs, current.as_deref()) else {
            return Err(ApiError::not_found(format!(
                "logs of an earlier instance of `{wname}`"
            )));
        };
        let file = workload_logs.join(&instance).join(if q.serial {
            "serial.log"
        } else {
            "console.log"
        });
        let body = tokio::fs::read(&file).await.unwrap_or_default();
        return Ok((
            [("x-ownlab-instance", HeaderSafe(&instance).to_string())],
            body,
        )
            .into_response());
    }

    // With --follow, wait for the first instance to appear.
    let mut picked = pick_instance(&d, &project, &wname, q.instance.as_deref());
    if picked.is_none() && q.follow {
        for _ in 0..600 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            picked = pick_instance(&d, &project, &wname, q.instance.as_deref());
            if picked.is_some() {
                break;
            }
        }
    }
    let Some((instance, _)) = picked else {
        return Ok(Body::empty().into_response());
    };
    let file = d
        .cfg
        .log_dir(project.as_str(), wname.as_str(), &instance)
        .join(if q.serial {
            "serial.log"
        } else {
            "console.log"
        });

    struct S {
        d: Arc<Daemon>,
        file: std::path::PathBuf,
        instance: String,
        offset: u64,
        follow: bool,
        done: bool,
    }
    let header_value = HeaderSafe(&instance).to_string();
    let state = S {
        d: d.clone(),
        file,
        instance,
        offset: 0,
        follow: q.follow,
        done: false,
    };
    let stream = futures_util::stream::unfold(state, |mut s| async move {
        loop {
            if s.done {
                return None;
            }
            let finished =
                s.d.rt()
                    .instances
                    .get(&s.instance)
                    .is_none_or(|i| i.finished);
            let chunk = read_from(&s.file, s.offset).await;
            if !chunk.is_empty() {
                s.offset += chunk.len() as u64;
                return Some((Ok::<Bytes, std::io::Error>(Bytes::from(chunk)), s));
            }
            // Rotated (see `logfile`): go on from the new file's start.
            if tokio::fs::metadata(&s.file)
                .await
                .is_ok_and(|m| m.len() < s.offset)
            {
                s.offset = 0;
                continue;
            }
            if !s.follow || finished {
                // One last read after the instance finished, then stop.
                s.done = true;
                let chunk = read_from(&s.file, s.offset).await;
                if chunk.is_empty() {
                    return None;
                }
                s.offset += chunk.len() as u64;
                return Some((Ok(Bytes::from(chunk)), s));
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("x-ownlab-instance", header_value)
        .body(Body::from_stream(stream))
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

struct HeaderSafe<'a>(&'a str);
impl std::fmt::Display for HeaderSafe<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            &self
                .0
                .chars()
                .filter(char::is_ascii_graphic)
                .collect::<String>(),
        )
    }
}

async fn read_from(path: &std::path::Path, offset: u64) -> Vec<u8> {
    let Ok(mut f) = tokio::fs::File::open(path).await else {
        return Vec::new();
    };
    if tokio::io::AsyncSeekExt::seek(&mut f, std::io::SeekFrom::Start(offset))
        .await
        .is_err()
    {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let _ = (&mut f).take(1 << 20).read_to_end(&mut buf).await;
    buf
}

fn switching(protocol: &'static str) -> Response {
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, protocol)
        .body(Body::empty())
        .expect("static response")
}

async fn exec(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
    Query(q): Query<ExecParams>,
    req: Request,
) -> R<Response> {
    let mut agent = open_exec(&d, &project, &wname, &q).await?;
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let mut io = TokioIo::new(upgraded);
                let _ = tokio::io::copy_bidirectional(&mut io, &mut agent).await;
            }
            Err(e) => tracing::warn!("exec upgrade failed: {e}"),
        }
    });
    Ok(switching("ownlab-exec"))
}

/// Start a process in a container's instance: a connection to its guest
/// agent, which then carries [`ownlab_api::guest::frame`]s both ways.
pub(crate) async fn open_exec(
    d: &Daemon,
    project: &str,
    wname: &str,
    q: &ExecParams,
) -> R<tokio::net::UnixStream> {
    let (project, wname) = (name(project)?, name(wname)?);
    let rec = load_workload(d, &project, &wname)?;
    if rec.spec.kind == WorkloadKind::Vm {
        return Err(ApiError::bad(
            "exec is only available for containers; use `ownlab console` or SSH for VMs",
        ));
    }
    let argv: Vec<String> =
        serde_json::from_str(&q.argv).map_err(|e| ApiError::bad(format!("argv: {e}")))?;
    if argv.is_empty() {
        return Err(ApiError::bad("no command given"));
    }
    let (instance, live) = pick_instance(d, &project, &wname, q.instance.as_deref())
        .ok_or_else(|| ApiError::conflict(format!("`{wname}` has no instances")))?;
    let running = d
        .rt()
        .instances
        .get(&instance)
        .is_some_and(|i| i.status.state == ownlab_api::status::InstanceState::Running);
    if !live || !running {
        return Err(ApiError::conflict(format!(
            "instance {instance} is not running"
        )));
    }
    let socket = d.cfg.instance_dir(&instance).join("vsock.sock");
    // Right after boot the instance is running before its agent listens:
    // wait for it a little.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut agent = loop {
        match ownlab_vmm::vsock_connect(&socket, ownlab_api::guest::AGENT_PORT).await {
            Ok(agent) => break agent,
            Err(_)
                if tokio::time::Instant::now() < deadline
                    && d.rt().instances.get(&instance).is_some_and(|i| {
                        i.status.state == ownlab_api::status::InstanceState::Running
                    }) =>
            {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(e) => {
                return Err(ApiError::conflict(format!(
                    "cannot reach the guest agent of {instance}: {e:#}"
                )));
            }
        }
    };
    let mut env = Vec::new();
    if q.tty {
        env.push("TERM=xterm-256color".to_owned());
    }
    let request = serde_json::to_string(&AgentRequest::Exec {
        argv,
        env,
        tty: q.tty,
    })
    .map_err(anyhow::Error::from)?;
    agent
        .write_all(format!("{request}\n").as_bytes())
        .await
        .map_err(anyhow::Error::from)?;
    Ok(agent)
}

async fn console(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
    req: Request,
) -> R<Response> {
    let hub = console_hub(&d, &project, &wname)?;
    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let (mut r, mut w) = tokio::io::split(TokioIo::new(upgraded));
        let mut rx = hub.output.subscribe();
        let out = tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(data) => {
                        if w.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    // A slow client misses some output but stays attached.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        let mut buf = vec![0u8; 1024];
        loop {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if hub
                        .input
                        .send(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        out.abort();
    });
    Ok(switching("ownlab-console"))
}

/// The serial console of a VM's running instance.
pub(crate) fn console_hub(d: &Daemon, project: &str, wname: &str) -> R<crate::daemon::ConsoleHub> {
    let (project, wname) = (name(project)?, name(wname)?);
    let rec = load_workload(d, &project, &wname)?;
    if rec.spec.kind == WorkloadKind::Container {
        return Err(ApiError::bad(
            "containers have no interactive console; use `ownlab exec NAME -- sh`",
        ));
    }
    let (instance, _) = pick_instance(d, &project, &wname, None)
        .ok_or_else(|| ApiError::conflict("no instances"))?;
    d.rt()
        .instances
        .get(&instance)
        .and_then(|i| i.console.clone())
        .ok_or_else(|| ApiError::conflict(format!("instance {instance} is not running")))
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

async fn runs(State(d): D, Path((project, wname)): Path<(String, String)>) -> R<Json<Vec<JobRun>>> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    load_workload(&d, &project, &wname)?;
    Ok(Json(d.store.runs(&project, &wname)?))
}

async fn trigger(State(d): D, Path((project, wname)): Path<(String, String)>) -> R<Json<JobRun>> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    load_workload(&d, &project, &wname)?;
    Ok(Json(
        crate::sched::start_run(&d, &project, &wname, RunTrigger::Manual)
            .map_err(|e| ApiError::conflict(format!("{e:#}")))?,
    ))
}

// ---------------------------------------------------------------------------
// Networks, volumes, buckets, secrets
// ---------------------------------------------------------------------------

async fn list_networks(State(d): D, Path(project): Path<String>) -> R<Json<Vec<NetworkView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    Ok(Json(
        p.networks
            .values()
            .map(|n| NetworkView {
                project: project.clone(),
                spec: n.spec.clone(),
                subnet: n.subnet,
                origin: n.origin,
            })
            .collect(),
    ))
}

async fn create_network(
    State(d): D,
    Path(project): Path<String>,
    Json(spec): Json<NetworkSpec>,
) -> R<Json<NetworkView>> {
    let project = name(&project)?;
    let n = spec.name.clone();
    d.mutate(&project, |p| {
        if p.networks.contains_key(&spec.name) {
            anyhow::bail!(ConflictError(format!(
                "network `{}` already exists",
                spec.name
            )));
        }
        p.networks.insert(
            spec.name.clone(),
            NetworkRecord {
                spec,
                subnet: ipnet::Ipv4Net::default(),
                origin: Origin::Cli,
            },
        );
        Ok(())
    })
    .await
    .map_err(conflict_or)?;
    crate::network::refresh(&d).await;
    let rec = d
        .store
        .load_project(&project)?
        .networks
        .remove(&n)
        .ok_or_else(|| ApiError::not_found("network"))?;
    Ok(Json(NetworkView {
        project,
        spec: rec.spec,
        subnet: rec.subnet,
        origin: rec.origin,
    }))
}

/// Refuse to change by hand what a database made: it is managed with the
/// database (`ownlab db`).
fn refuse_if_database(owner: Option<&Name>, kind: &str, n: &Name) -> anyhow::Result<()> {
    if let Some(db) = owner {
        anyhow::bail!(ConflictError(format!(
            "{kind} `{n}` belongs to database `{db}`; it changes with the database (`ownlab db`)"
        )));
    }
    Ok(())
}

/// Refuse to delete a resource that workloads still reference, naming them
/// (deleting it would leave the project invalid).
pub(crate) fn refuse_if_used(
    p: &crate::store::Project,
    kind: &str,
    n: &Name,
    uses: impl Fn(&WorkloadSpec) -> bool,
) -> anyhow::Result<()> {
    let users: Vec<_> = p
        .workloads
        .values()
        .filter(|w| uses(&w.spec))
        .map(|w| format!("`{}`", w.spec.name))
        .collect();
    if users.is_empty() {
        return Ok(());
    }
    let s = if users.len() == 1 { "" } else { "s" };
    anyhow::bail!(ConflictError(format!(
        "{kind} `{n}` is used by workload{s} {}",
        users.join(", ")
    )))
}

async fn delete_network(State(d): D, Path((project, n)): Path<(String, String)>) -> R<StatusCode> {
    let (project, n) = (name(&project)?, name(&n)?);
    d.mutate(&project, |p| {
        refuse_if_used(p, "network", &n, |w| w.networks.contains(&n))?;
        p.networks
            .remove(&n)
            .ok_or_else(|| NotFoundError(format!("network `{n}`")))?;
        Ok(())
    })
    .await
    .map_err(conflict_or)?;
    crate::network::refresh(&d).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_volumes(State(d): D, Path(project): Path<String>) -> R<Json<Vec<VolumeView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    let rt = d.rt();
    Ok(Json(
        p.volumes
            .values()
            .map(|v| VolumeView {
                project: project.clone(),
                spec: v.spec.clone(),
                attached_to: rt
                    .instances
                    .values()
                    .find(|i| {
                        i.live() && i.status.project == project && i.volumes.contains(&v.spec.name)
                    })
                    .map(|i| i.status.name.clone()),
                origin: v.origin,
                database: v.database.clone(),
            })
            .collect(),
    ))
}

async fn create_volume(
    State(d): D,
    Path(project): Path<String>,
    Json(spec): Json<VolumeSpec>,
) -> R<StatusCode> {
    let project = name(&project)?;
    d.mutate(&project, |p| {
        if p.volumes.contains_key(&spec.name) {
            anyhow::bail!(ConflictError(format!(
                "volume `{}` already exists",
                spec.name
            )));
        }
        p.volumes.insert(
            spec.name.clone(),
            VolumeRecord {
                spec,
                origin: Origin::Cli,
                database: None,
            },
        );
        Ok(())
    })
    .await
    .map_err(conflict_or)?;
    Ok(StatusCode::CREATED)
}

/// Soft delete: the volume goes to the trash with its data (see
/// [`crate::trash`]).
async fn delete_volume(
    State(d): D,
    Path((project, n)): Path<(String, String)>,
) -> R<Json<TrashedView>> {
    let (project, n) = (name(&project)?, name(&n)?);
    let view = crate::trash::delete(&d, &project, crate::trash::Kind::Volume, &n, |p| {
        refuse_if_database(
            p.volumes.get(&n).and_then(|v| v.database.as_ref()),
            "volume",
            &n,
        )?;
        // Checked under the write lock, so the check and the removal see
        // the same state.
        let in_use = d
            .rt()
            .instances
            .values()
            .any(|i| i.live() && i.status.project == project && i.volumes.contains(&n));
        if in_use {
            anyhow::bail!(ConflictError(format!(
                "volume `{n}` is attached to a running instance"
            )));
        }
        refuse_if_used(p, "volume", &n, |w| w.mounts.iter().any(|m| m.volume == n))
    })
    .await
    .map_err(conflict_or)?;
    Ok(Json(view))
}

async fn list_buckets(State(d): D, Path(project): Path<String>) -> R<Json<Vec<BucketView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    let mut out = Vec::new();
    for b in p.buckets.values() {
        let (objects, bytes) = d
            .objects
            .usage(project.as_str(), b.spec.name.as_str())
            .await;
        let grants = p
            .workloads
            .values()
            .flat_map(|w| {
                w.spec
                    .buckets
                    .iter()
                    .filter(|g| g.bucket == b.spec.name)
                    .map(|g| (w.spec.name.clone(), g.access))
            })
            .collect();
        out.push(BucketView {
            project: project.clone(),
            spec: b.spec.clone(),
            objects,
            bytes,
            grants,
            origin: b.origin,
        });
    }
    Ok(Json(out))
}

async fn create_bucket(
    State(d): D,
    Path(project): Path<String>,
    Json(spec): Json<BucketSpec>,
) -> R<StatusCode> {
    let project = name(&project)?;
    let n = spec.name.clone();
    d.mutate(&project, |p| {
        if p.buckets.contains_key(&spec.name) {
            anyhow::bail!(ConflictError(format!(
                "bucket `{}` already exists",
                spec.name
            )));
        }
        p.buckets.insert(
            spec.name.clone(),
            BucketRecord {
                spec,
                origin: Origin::Cli,
            },
        );
        Ok(())
    })
    .await
    .map_err(conflict_or)?;
    d.objects
        .create_bucket(project.as_str(), n.as_str())
        .await?;
    Ok(StatusCode::CREATED)
}

/// Soft delete: the bucket goes to the trash with its objects (see
/// [`crate::trash`]).
async fn delete_bucket(
    State(d): D,
    Path((project, n)): Path<(String, String)>,
) -> R<Json<TrashedView>> {
    let (project, n) = (name(&project)?, name(&n)?);
    let view = crate::trash::delete(&d, &project, crate::trash::Kind::Bucket, &n, |p| {
        refuse_if_used(p, "bucket", &n, |w| w.buckets.iter().any(|g| g.bucket == n))
    })
    .await
    .map_err(conflict_or)?;
    Ok(Json(view))
}

async fn list_trash(State(d): D, Path(project): Path<String>) -> R<Json<Vec<TrashedView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    let mut out = Vec::new();
    for (id, rec) in &p.trash {
        out.push(crate::trash::view(&d, &project, id, rec).await);
    }
    // Newest first.
    out.sort_by_key(|t| std::cmp::Reverse(t.deleted_at));
    Ok(Json(out))
}

async fn restore_trashed(
    State(d): D,
    Path((project, id)): Path<(String, String)>,
    Json(req): Json<RestoreRequest>,
) -> R<StatusCode> {
    let project = name(&project)?;
    crate::trash::restore(&d, &project, &id, req.name)
        .await
        .map_err(conflict_or)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Hard delete of a trash entry: the only way a volume's or bucket's data
/// is deleted.
async fn purge_trashed(State(d): D, Path((project, id)): Path<(String, String)>) -> R<StatusCode> {
    let project = name(&project)?;
    crate::trash::purge(&d, &project, &id)
        .await
        .map_err(conflict_or)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_secrets(State(d): D, Path(project): Path<String>) -> R<Json<Vec<SecretView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    Ok(Json(
        p.secrets
            .iter()
            .map(|(n, s)| SecretView {
                project: project.clone(),
                name: n.clone(),
                database: s.database.clone(),
                updated_at: s.updated_at,
            })
            .collect(),
    ))
}

async fn set_secret(
    State(d): D,
    Path((project, n)): Path<(String, String)>,
    Json(v): Json<SecretValue>,
) -> R<StatusCode> {
    let (project, n) = (name(&project)?, name(&n)?);
    d.mutate(&project, |p| {
        refuse_if_database(
            p.secrets.get(&n).and_then(|s| s.database.as_ref()),
            "secret",
            &n,
        )?;
        p.secrets.insert(
            n,
            SecretRecord {
                value: v.value,
                updated_at: time::OffsetDateTime::now_utc(),
                origin: Origin::Cli,
                database: None,
            },
        );
        Ok(())
    })
    .await
    .map_err(conflict_or)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_secret(State(d): D, Path((project, n)): Path<(String, String)>) -> R<StatusCode> {
    let (project, n) = (name(&project)?, name(&n)?);
    d.mutate(&project, |p| {
        refuse_if_database(
            p.secrets.get(&n).and_then(|s| s.database.as_ref()),
            "secret",
            &n,
        )?;
        refuse_if_used(p, "secret", &n, |w| w.granted_secrets().any(|s| *s == n))?;
        p.secrets
            .remove(&n)
            .ok_or_else(|| NotFoundError(format!("secret `{n}`")))?;
        Ok(())
    })
    .await
    .map_err(conflict_or)?;
    Ok(StatusCode::NO_CONTENT)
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
