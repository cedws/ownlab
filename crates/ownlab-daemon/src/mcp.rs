//! The Model Context Protocol server, for AI agents: `/mcp` on the web
//! console's address, if `[mcp]` is enabled.
//!
//! Every tool is a call to the daemon's own API, made as the client whose
//! token came with the request, so an agent can do what someone approved for
//! it in the console and nothing more (see [`crate::web::oauth`]). It is only
//! offered the tools that allows.
//!
//! The transport is Streamable HTTP, without any state between requests.
//! Both the current protocol revision, where each request says all about
//! itself, and earlier ones, which start with `initialize`, are spoken. Only
//! the tools capability is implemented.

use std::convert::Infallible;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use ownlab_api::Manifest;
use ownlab_api::api::{
    ApplyRequest, ApplyResponse, BackupStatus, BackupView, BucketView, DaemonInfo, DatabaseStats,
    DatabaseView, ForkRequest, JobRun, PolicyParse, PolicySource, PolicyView, RestoreBackupRequest,
    RestoreReport, RestoreRequest, S3Credentials, SecretValue, SecretView, SnapshotView,
    TakeSnapshot, TrashedView, VolumeView, WorkloadView,
};
use ownlab_api::auth::{Level, Scope};
use ownlab_api::guest::frame;
use ownlab_api::name::Name;
use ownlab_api::resource::{BucketSpec, DatabaseSpec, VolumeSpec, WorkloadSpec};
use ownlab_api::status::InstanceState;
use ownlab_client::{Client, QUERY, utf8_percent_encode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::api::routes::Caller;

/// The protocol revision where requests stand on their own.
const CURRENT: &str = "2026-07-28";
/// The ones before, which start with `initialize`; newest first.
const EARLIER: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

// Errors the protocol defines.
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const HEADER_MISMATCH: i64 = -32020;
const UNSUPPORTED_VERSION: i64 = -32022;

/// Where a request says which revision it is in.
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// Most output a tool returns from logs, exec, or a console (per stream).
const DEFAULT_MAX_BYTES: usize = 64 << 10;
const MAX_MAX_BYTES: usize = 1 << 20;

const INSTRUCTIONS: &str = "\
ownlab is a rootless cloud in a box: containers (OCI images in \
microVMs), full VMs (cloud disk images), managed Postgres databases, volumes, \
S3 buckets, secrets, and scheduled jobs. Resources live in projects; every tool takes an \
optional `project`, with a default.

Networking is deny by default: each project has a policy, one rule per line, \
and nothing it doesn't allow is possible. `api -> db:5432` (TCP unless `/udp`), \
`{web, api} <-> {web, api}` (both ways, any port), `api -> internet: \
pypi.org:443, *:53/udp`, `api -> bucket:uploads (read-write)`, \
`* -> metrics:9100` (every workload and database). Who on the tailnet may \
connect is up to the tailnet's own policy, not this one. Read it with \
`get_policy`, check a change with `check_policy`, save it with `set_policy`; \
changes apply to running instances without restarting them.

Workload specs use the field names of a `[[workload]]` table in \
`ownlab.toml`. The `update_*` tools change some fields of what exists and \
keep the others. To change several things at once, `export` the project, edit \
the manifest, `diff` it, then `apply` it. `apply` without `prune` never \
deletes anything.

Containers support `exec`; VMs have a serial `console` instead.";

/// The MCP endpoint, on top of the API's router. The caller puts a
/// [`Caller`] on each request.
pub fn router(api: Router) -> Router {
    Router::new().route("/mcp", post(receive)).with_state(api)
}

/// A client of the API within this process, for `caller`.
pub(crate) fn client(api: Router, caller: Caller) -> Client {
    let api = api.layer(Extension(caller));
    Client::within(move || {
        let (ours, theirs) = tokio::io::duplex(64 << 10);
        let service = TowerToHyperService::new(api.clone());
        tokio::spawn(async move {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(theirs), service)
                .with_upgrades()
                .await;
        });
        ours
    })
}

fn rpc_result(id: &Value, result: Value) -> Value {
    let mut msg = json!({ "jsonrpc": "2.0", "id": id });
    msg["result"] = result;
    msg
}

/// Why a message can't be answered.
#[derive(Debug)]
struct RpcError {
    status: StatusCode,
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    fn new(status: StatusCode, code: i64, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            data: None,
        }
    }

    fn bad(code: i64, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    fn unsupported(version: &str) -> Self {
        Self {
            data: Some(json!({ "supported": [CURRENT], "requested": version })),
            ..Self::bad(UNSUPPORTED_VERSION, "Unsupported protocol version")
        }
    }

    fn answer(self, id: &Value) -> Response {
        let mut error = json!({ "code": self.code, "message": self.message });
        if let Some(data) = self.data {
            error["data"] = data;
        }
        let msg = json!({ "jsonrpc": "2.0", "id": id, "error": error });
        (self.status, Json(msg)).into_response()
    }
}

/// Take one message, as each is a request of its own.
async fn receive(
    State(api): State<Router>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return RpcError::bad(PARSE_ERROR, format!("parse error: {e}")).answer(&Value::Null);
        }
    };
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return RpcError::bad(INVALID_REQUEST, "expected one JSON-RPC request")
            .answer(&Value::Null);
    };
    // Notifications (initialized, cancelled, ...) need no answer.
    let Some(id) = msg.get("id").filter(|v| !v.is_null()) else {
        return StatusCode::ACCEPTED.into_response();
    };
    let params = msg.get("params").unwrap_or(&Value::Null);
    let current = match is_current(&headers, method, params) {
        Ok(c) => c,
        Err(e) => return e.answer(id),
    };
    let server = Server::new(client(api, caller.clone()), caller.scope);
    if method != "tools/call" {
        return match server.about(method, params, current) {
            Ok(result) => Json(rpc_result(id, result)).into_response(),
            Err(e) => e.answer(id),
        };
    }
    let (tool, args) = match server.find(params) {
        Ok(v) => v,
        Err(e) => return e.answer(id),
    };
    let id = id.clone();
    let run = async move {
        let (text, is_error) = match server.call(tool, &args).await {
            Ok(text) => (text, false),
            Err(e) => (format!("{e:#}"), true),
        };
        rpc_result(
            &id,
            json!({
                "resultType": "complete",
                "content": [{ "type": "text", "text": text }],
                "isError": is_error,
            }),
        )
    };
    let streams = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/event-stream"));
    if !streams {
        return Json(run.await).into_response();
    }
    // As a stream of one event, whose comments meanwhile keep a connection
    // that waits for a long command open. If the client goes away, the
    // stream is dropped, and the call with it.
    let answer = futures_util::stream::once(async move {
        Ok::<_, Infallible>(
            Event::default()
                .event("message")
                .data(run.await.to_string()),
        )
    });
    (
        [("x-accel-buffering", "no")],
        Sse::new(answer).keep_alive(KeepAlive::default()),
    )
        .into_response()
}

/// Whether a request is in the current protocol revision, or else in an
/// earlier one. What the current one repeats in headers has to match.
fn is_current(headers: &HeaderMap, method: &str, params: &Value) -> Result<bool, RpcError> {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let version = header("mcp-protocol-version");
    let Some(meta) = params["_meta"][META_VERSION].as_str() else {
        return match version {
            None => Ok(false),
            Some(v) if EARLIER.contains(&v) => Ok(false),
            Some(CURRENT) => Err(RpcError::bad(
                HEADER_MISMATCH,
                format!("Header mismatch: the request has no `{META_VERSION}` in its `_meta`"),
            )),
            Some(v) => Err(RpcError::unsupported(v)),
        };
    };
    if meta != CURRENT {
        return Err(RpcError::unsupported(meta));
    }
    let name = params["name"].as_str().filter(|_| method == "tools/call");
    for (key, want) in [
        ("MCP-Protocol-Version", Some(meta)),
        ("Mcp-Method", Some(method)),
        ("Mcp-Name", name),
    ] {
        if want.is_some() && header(key).map(decoded).as_deref() != want {
            return Err(RpcError::bad(
                HEADER_MISMATCH,
                format!("Header mismatch: `{key}` is missing, or isn't what the body says"),
            ));
        }
    }
    Ok(true)
}

/// A header's value, which is `=?base64?...?=` if it can't be as it is.
fn decoded(value: &str) -> String {
    value
        .strip_prefix("=?base64?")
        .and_then(|v| v.strip_suffix("?="))
        .and_then(|v| base64::engine::general_purpose::STANDARD.decode(v).ok())
        .and_then(|v| String::from_utf8(v).ok())
        .unwrap_or_else(|| value.to_owned())
}

/// Answers one request.
#[derive(Debug)]
struct Server {
    client: Client,
    /// What the agent may do. The API enforces it; here it only decides
    /// what to offer.
    scope: Scope,
    /// Where tools work unless told otherwise.
    project: Name,
}

impl Server {
    fn new(client: Client, scope: Scope) -> Self {
        let project = match scope.projects.as_slice() {
            [only] => only.clone(),
            _ => "default".parse().expect("a valid name"),
        };
        Self {
            client,
            scope,
            project,
        }
    }

    /// Answer a request about the server, rather than to do something.
    fn about(&self, method: &str, params: &Value, current: bool) -> Result<Value, RpcError> {
        let info = json!({
            "name": "ownlab",
            "title": "ownlab",
            "version": env!("CARGO_PKG_VERSION"),
        });
        let mut result = match (method, current) {
            ("tools/list", _) => {
                let tools: Vec<Value> = self.tools().map(|t| t.describe(&self.project)).collect();
                json!({ "tools": tools })
            }
            ("server/discover", true) => json!({
                "supportedVersions": [CURRENT],
                "capabilities": { "tools": {} },
                "instructions": self.instructions(),
            }),
            ("initialize", false) => {
                let wanted = params["protocolVersion"].as_str();
                json!({
                    "protocolVersion": wanted
                        .filter(|v| EARLIER.contains(v))
                        .unwrap_or(EARLIER[0]),
                    "capabilities": { "tools": {} },
                    "serverInfo": info,
                    "instructions": self.instructions(),
                })
            }
            ("ping", false) => json!({}),
            _ => {
                let status = if current {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::OK
                };
                let message = format!("Method `{method}` not found");
                return Err(RpcError::new(status, METHOD_NOT_FOUND, message));
            }
        };
        if current {
            result["resultType"] = "complete".into();
            result["_meta"] = json!({ "io.modelcontextprotocol/serverInfo": info });
            // What there is depends on who asks, and changes with updates.
            result["ttlMs"] = 60_000.into();
            result["cacheScope"] = "private".into();
        }
        Ok(result)
    }

    fn instructions(&self) -> String {
        let limit = if self.scope.projects.is_empty() {
            String::new()
        } else {
            let names: Vec<&str> = self.scope.projects.iter().map(Name::as_str).collect();
            format!(" to only these projects: {}", names.join(", "))
        };
        format!(
            "{INSTRUCTIONS}\n\nHost paths and ports are those of the machine ownlab runs on, \
             usually not yours. You have {} access{limit}.",
            self.scope.level
        )
    }

    /// The tools the agent may use.
    fn tools(&self) -> impl Iterator<Item = &'static Tool> {
        TOOLS.iter().filter(|t| t.allowed(&self.scope))
    }

    /// The tool a `tools/call` is for, and its arguments.
    fn find(&self, params: &Value) -> Result<(&'static str, Args), RpcError> {
        let name = params["name"].as_str().unwrap_or_default();
        let tool = self.tools().find(|t| t.name == name).ok_or_else(|| {
            RpcError::new(
                StatusCode::OK,
                INVALID_PARAMS,
                format!("Unknown tool: `{name}`"),
            )
        })?;
        let args = params["arguments"].as_object().cloned();
        Ok((tool.name, Args(args.unwrap_or_default())))
    }

    fn path(&self, args: &Args, rest: &str) -> Result<String> {
        Ok(format!(
            "/v1/projects/{}{rest}",
            args.project(&self.project)?
        ))
    }

    async fn call(&self, tool: &str, a: &Args) -> Result<String> {
        let c = &self.client;
        match tool {
            "info" => pretty(&c.get::<DaemonInfo>("/v1/info").await?),
            "list_projects" => pretty(&c.get::<Vec<Name>>("/v1/projects").await?),
            "delete_project" => {
                let path = self.path(a, "")?;
                c.delete(&path).await?;
                Ok(format!("deleted project {}", a.project(&self.project)?))
            }
            "list_workloads" => pretty(
                &c.get::<Vec<WorkloadView>>(&self.path(a, "/workloads")?)
                    .await?,
            ),
            "get_workload" => pretty(&c.get::<WorkloadView>(&self.workload(a, "")?).await?),
            "logs" => self.logs(a).await,
            "list_runs" => pretty(&c.get::<Vec<JobRun>>(&self.workload(a, "/runs")?).await?),
            "stats" => {
                let path = if a.bool("all_projects") {
                    "/v1/stats".to_owned()
                } else {
                    format!(
                        "/v1/stats?project={}",
                        q(a.project(&self.project)?.as_str())
                    )
                };
                pretty(
                    &c.get::<Vec<ownlab_api::status::InstanceStats>>(&path)
                        .await?,
                )
            }
            "events" => self.events(a).await,
            "tailnet_status" => pretty(
                &c.get::<ownlab_api::status::TailscaleStatus>("/v1/tailscale")
                    .await?,
            ),
            "get_policy" => {
                let v: PolicyView = c.get(&self.path(a, "/policy")?).await?;
                Ok(if v.source.trim().is_empty() {
                    "(empty: nothing may talk to anything)".into()
                } else {
                    v.source
                })
            }
            "check_policy" => pretty(
                &c.post::<_, PolicyParse>(
                    &self.path(a, "/policy/parse")?,
                    &PolicySource {
                        source: a.str("source")?.to_owned(),
                    },
                )
                .await?
                .errors,
            ),
            "list_volumes" => pretty(&c.get::<Vec<VolumeView>>(&self.path(a, "/volumes")?).await?),
            "list_buckets" => pretty(&c.get::<Vec<BucketView>>(&self.path(a, "/buckets")?).await?),
            "list_secrets" => pretty(&c.get::<Vec<SecretView>>(&self.path(a, "/secrets")?).await?),
            "list_trash" => pretty(&c.get::<Vec<TrashedView>>(&self.path(a, "/trash")?).await?),
            "registry_status" => pretty(
                &c.get::<ownlab_api::api::RegistryStatus>("/v1/registry")
                    .await?,
            ),
            "delete_image" => {
                let r = a.str("reference")?;
                c.delete(&format!("/v1/registry/images?reference={}", q(r)))
                    .await?;
                Ok(format!("deleted {r}; its layers go with registry_gc"))
            }
            "registry_gc" => pretty(
                &c.post::<_, ownlab_api::api::RegistryGcReport>("/v1/registry/gc", &())
                    .await?,
            ),
            "export" => {
                let m: Manifest = c.get(&self.path(a, "/export")?).await?;
                Ok(m.to_toml()?)
            }
            "diff" => self.apply(a, true).await,

            "create_workload" => {
                let spec: WorkloadSpec = a.parse("spec")?;
                pretty(
                    &c.post::<_, WorkloadView>(&self.path(a, "/workloads")?, &spec)
                        .await?,
                )
            }
            "update_workload" => {
                let path = self.workload(a, "")?;
                let old: WorkloadView = c.get(&path).await?;
                let spec: WorkloadSpec = changed(&old.spec, a)?;
                pretty(&c.put::<_, WorkloadView>(&path, &spec).await?)
            }
            "start_workload" => {
                c.post_no_content(&self.workload(a, "/start")?).await?;
                Ok(format!("started {}", a.str("name")?))
            }
            "stop_workload" => {
                c.post_no_content(&self.workload(a, "/stop")?).await?;
                Ok(format!("stopping {}", a.str("name")?))
            }
            "delete_workload" => {
                let path = self.workload(a, "")?;
                if !a.bool("force") {
                    let w: WorkloadView = c.get(&path).await?;
                    if w.instances.iter().any(|i| is_live(i.state)) {
                        bail!(
                            "`{}` is running; stop it first or pass force",
                            a.str("name")?
                        );
                    }
                }
                c.delete(&path).await?;
                Ok(format!("deleted {}", a.str("name")?))
            }
            "set_policy" => {
                c.put::<_, PolicyView>(
                    &self.path(a, "/policy")?,
                    &PolicySource {
                        source: a.str("source")?.to_owned(),
                    },
                )
                .await?;
                Ok("policy saved".into())
            }
            "trigger_job" => pretty(
                &c.post::<_, JobRun>(&self.workload(a, "/runs")?, &json!({}))
                    .await?,
            ),
            "exec" => self.exec(a).await,
            "console" => self.console(a).await,

            "create_volume" => {
                let spec: VolumeSpec = a.parse("spec")?;
                c.post_unit(&self.path(a, "/volumes")?, &spec).await?;
                Ok(format!("created volume {} ({})", spec.name, spec.size))
            }
            "create_bucket" => {
                let spec: BucketSpec = a.parse("spec")?;
                c.post_unit(&self.path(a, "/buckets")?, &spec).await?;
                Ok(format!("created bucket {}", spec.name))
            }
            "update_volume" => {
                let n = name(a.str("name")?)?;
                let all: Vec<VolumeView> = c.get(&self.path(a, "/volumes")?).await?;
                let old = all.into_iter().find(|v| v.spec.name == n);
                let old = old.with_context(|| format!("volume `{n}` not found"))?;
                let spec: VolumeSpec = changed(&old.spec, a)?;
                c.put_unit(&self.path(a, &format!("/volumes/{n}"))?, &spec)
                    .await?;
                Ok(format!("updated volume {n} ({})", spec.size))
            }
            "update_bucket" => {
                let n = name(a.str("name")?)?;
                let all: Vec<BucketView> = c.get(&self.path(a, "/buckets")?).await?;
                let old = all.into_iter().find(|b| b.spec.name == n);
                let old = old.with_context(|| format!("bucket `{n}` not found"))?;
                let spec: BucketSpec = changed(&old.spec, a)?;
                c.put_unit(&self.path(a, &format!("/buckets/{n}"))?, &spec)
                    .await?;
                Ok(format!("updated bucket {n}"))
            }
            "delete_volume" | "delete_bucket" => {
                let kind = tool.trim_start_matches("delete_");
                let n = name(a.str("name")?)?;
                pretty(
                    &c.delete_json::<TrashedView>(&self.path(a, &format!("/{kind}s/{n}"))?)
                        .await?,
                )
            }
            "list_snapshots" => pretty(
                &c.get::<Vec<SnapshotView>>(&self.path(a, "/snapshots")?)
                    .await?,
            ),
            "take_snapshot" => {
                let req = TakeSnapshot {
                    workload: name(a.str("workload")?)?,
                    name: a.opt_str("name")?.map(name).transpose()?,
                    instance: a.opt_str("instance")?.map(str::to_owned),
                };
                let s: SnapshotView = c.post(&self.path(a, "/snapshots")?, &req).await?;
                pretty(&s)
            }
            "restore_snapshot" => {
                let path = format!("/snapshots/{}/restore", q(a.str("snapshot")?));
                let w: WorkloadView = c.post(&self.path(a, &path)?, &()).await?;
                Ok(format!("restoring {}", w.spec.name))
            }
            "fork_workload" => {
                let (from, instance) = match a.opt_str("snapshot")? {
                    Some(s) => (format!("/snapshots/{}/fork", q(s)), None),
                    None => (
                        format!("/workloads/{}/fork", q(a.str("workload")?)),
                        a.opt_str("instance")?.map(str::to_owned),
                    ),
                };
                let req = ForkRequest {
                    name: name(a.str("name")?)?,
                    instance,
                };
                let w: WorkloadView = c.post(&self.path(a, &from)?, &req).await?;
                Ok(format!("starting {}", w.spec.name))
            }
            "delete_snapshot" => {
                let s = a.str("snapshot")?;
                c.delete(&self.path(a, &format!("/snapshots/{}", q(s)))?)
                    .await?;
                Ok(format!("deleted snapshot {s}"))
            }
            "restore_trashed" => {
                let id = a.str("id")?;
                let req = RestoreRequest {
                    name: a.opt_str("name")?.map(name).transpose()?,
                };
                c.post_unit(&self.path(a, &format!("/trash/{}/restore", q(id)))?, &req)
                    .await?;
                Ok(format!("restored trash entry {id}"))
            }
            "purge_trashed" => {
                let id = a.str("id")?;
                c.delete(&self.path(a, &format!("/trash/{}", q(id)))?)
                    .await?;
                Ok(format!("purged trash entry {id}; its data is deleted"))
            }
            "delete_secret" => {
                let kind = tool.trim_start_matches("delete_");
                let n = name(a.str("name")?)?;
                c.delete(&self.path(a, &format!("/{kind}s/{n}"))?).await?;
                Ok(format!("deleted {kind} {n}"))
            }
            "set_secret" => {
                let n = name(a.str("name")?)?;
                let value = SecretValue {
                    value: a.str("value")?.to_owned(),
                };
                c.put_unit(&self.path(a, &format!("/secrets/{n}"))?, &value)
                    .await?;
                Ok(format!("set secret {n}"))
            }
            "apply" => self.apply(a, a.bool("dry_run")).await,

            "list_databases" => pretty(
                &c.get::<Vec<DatabaseView>>(&self.path(a, "/databases")?)
                    .await?,
            ),
            "get_database" => pretty(&c.get::<DatabaseView>(&self.database(a, "")?).await?),
            "database_stats" => {
                pretty(&c.get::<DatabaseStats>(&self.database(a, "/stats")?).await?)
            }
            "create_database" => {
                let spec: DatabaseSpec = a.parse("spec")?;
                pretty(
                    &c.post::<_, DatabaseView>(&self.path(a, "/databases")?, &spec)
                        .await?,
                )
            }
            "update_database" => {
                let path = self.database(a, "")?;
                let old: DatabaseView = c.get(&path).await?;
                let spec: DatabaseSpec = changed(&old.spec, a)?;
                pretty(&c.put::<_, DatabaseView>(&path, &spec).await?)
            }
            "delete_database" => {
                pretty(&c.delete_json::<TrashedView>(&self.database(a, "")?).await?)
            }
            "list_backups" => {
                let path = match a.opt_str("database")? {
                    Some(n) => self.path(a, &format!("/databases/{}/backups", name(n)?))?,
                    None => self.path(a, "/backups")?,
                };
                pretty(&c.get::<Vec<BackupView>>(&path).await?)
            }
            "backup_database" => {
                let b: BackupView = c
                    .post(&self.database(a, "/backups?wait=true")?, &())
                    .await?;
                if b.status == BackupStatus::Failed {
                    bail!(
                        "backup {} failed: {}",
                        b.id,
                        b.error.as_deref().unwrap_or_default()
                    );
                }
                pretty(&b)
            }
            "restore_database" => {
                let req = RestoreBackupRequest {
                    backup: a.str("backup")?.to_owned(),
                };
                pretty(
                    &c.post::<_, RestoreReport>(&self.database(a, "/restore")?, &req)
                        .await?,
                )
            }
            "delete_backup" => {
                let id = a.str("backup")?;
                c.delete(&self.path(a, &format!("/backups/{}", q(id)))?)
                    .await?;
                Ok(format!("deleted backup {id}"))
            }
            "s3_credentials" => pretty(&c.get::<S3Credentials>("/v1/s3/credentials").await?),
            _ => Err(anyhow!("unknown tool `{tool}`")),
        }
    }

    /// The API path of the database named by `name`, plus `rest`.
    fn database(&self, a: &Args, rest: &str) -> Result<String> {
        self.path(a, &format!("/databases/{}{rest}", name(a.str("name")?)?))
    }

    /// The API path of the workload named by `name`, plus `rest`.
    fn workload(&self, a: &Args, rest: &str) -> Result<String> {
        self.path(a, &format!("/workloads/{}{rest}", name(a.str("name")?)?))
    }

    async fn logs(&self, a: &Args) -> Result<String> {
        let mut path = self.workload(a, "/logs?follow=false")?;
        for flag in ["serial", "previous"] {
            path.push_str(&format!("&{flag}={}", a.bool(flag)));
        }
        if let Some(i) = a.opt_str("instance")? {
            path.push_str(&format!("&instance={}", q(i)));
        }
        let mut body = self.client.stream(&path).await?;
        let mut out = Tail::new(a.max_bytes()?);
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame?.into_data() {
                out.push(&data);
            }
        }
        Ok(if out.total == 0 {
            "(no output)".to_owned()
        } else {
            out.text()
        })
    }

    async fn events(&self, a: &Args) -> Result<String> {
        let tail = a.u64("tail")?.unwrap_or(50);
        let mut path = format!("/v1/events?follow=false&tail={tail}");
        if !a.bool("all_projects") {
            path.push_str(&format!(
                "&project={}",
                q(a.project(&self.project)?.as_str())
            ));
        }
        let mut body = self.client.stream(&path).await?;
        let mut raw = Vec::new();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame?.into_data() {
                raw.extend_from_slice(&data);
            }
        }
        let events: Vec<Value> = raw
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(serde_json::from_slice)
            .collect::<Result<_, _>>()
            .context("decoding events")?;
        pretty(&events)
    }

    async fn apply(&self, a: &Args, dry_run: bool) -> Result<String> {
        let manifest = Manifest::from_toml(a.str("manifest")?)?;
        // The files and environment variables a manifest names for its secrets
        // aren't read: here they would be the daemon's, not the agent's.
        let secrets = match a.0.get("secrets") {
            Some(given) => serde_json::from_value(given.clone()).context("secrets")?,
            None => std::collections::BTreeMap::new(),
        };
        let req = ApplyRequest {
            manifest,
            secrets,
            prune: a.bool("prune"),
            dry_run,
        };
        let resp: ApplyResponse = self.client.post("/v1/apply", &req).await?;
        let mut out = String::new();
        if resp.changes.is_empty() {
            out.push_str("no changes\n");
        }
        for c in &resp.changes {
            out.push_str(&format!(
                "{} {} {}\n",
                serde_json::to_value(c.action)?.as_str().unwrap_or_default(),
                c.kind,
                c.name
            ));
            for d in &c.details {
                out.push_str(&format!("    {d}\n"));
            }
        }
        out.push_str(if resp.applied {
            "applied"
        } else {
            "not applied (dry run)"
        });
        Ok(out)
    }

    async fn exec(&self, a: &Args) -> Result<String> {
        let argv: Vec<String> = a.parse("command")?;
        if argv.is_empty() {
            bail!("command is empty");
        }
        let mut path = self.workload(
            a,
            &format!("/exec?argv={}&tty=false", q(&serde_json::to_string(&argv)?)),
        )?;
        if let Some(i) = a.opt_str("instance")? {
            path.push_str(&format!("&instance={}", q(i)));
        }
        let timeout = Duration::from_secs(a.u64("timeout_secs")?.unwrap_or(120));
        let max = a.max_bytes()?;

        let io = self.client.upgrade(&path, "ownlab-exec").await?;
        let (mut r, mut w) = tokio::io::split(io);
        let mut input = Vec::new();
        if let Some(stdin) = a.opt_str("stdin")? {
            for chunk in stdin.as_bytes().chunks(32 << 10) {
                input.extend(frame::encode(frame::STDIN, chunk));
            }
        }
        input.extend(frame::encode(frame::STDIN_EOF, &[]));
        // Written alongside reading, so a large stdin can't deadlock
        // against a process that writes before it reads.
        let feed = async move {
            let _ = w.write_all(&input).await;
            // Keep the write half open until the session ends.
            std::future::pending::<()>().await;
        };

        let (mut stdout, mut stderr) = (Tail::new(max), Tail::new(max));
        let mut errors = Vec::new();
        let read = async {
            while let Ok((kind, payload)) = frame::read_async(&mut r).await {
                match kind {
                    frame::STDOUT => stdout.push(&payload),
                    frame::STDERR => stderr.push(&payload),
                    frame::ERROR => errors.push(String::from_utf8_lossy(&payload).into_owned()),
                    frame::EXIT => return Some(frame::exit_code(&payload)),
                    _ => {}
                }
            }
            None
        };
        let outcome = tokio::time::timeout(timeout, async {
            tokio::select! {
                code = read => code,
                () = feed => None,
            }
        })
        .await;

        let mut out = match outcome {
            Ok(Some(code)) => format!("exit code: {code}\n"),
            Ok(None) => {
                "the connection to the instance was lost before the command exited\n".into()
            }
            Err(_) => format!(
                "timed out after {}s; the command may still be running\n",
                timeout.as_secs()
            ),
        };
        for e in &errors {
            out.push_str(&format!("error: {e}\n"));
        }
        for (label, t) in [("stdout", &stdout), ("stderr", &stderr)] {
            if t.total > 0 {
                out.push_str(&format!("--- {label} ---\n{}", t.text()));
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
        Ok(out)
    }

    async fn console(&self, a: &Args) -> Result<String> {
        let path = self.workload(a, "/console")?;
        let wait = Duration::from_secs_f64(a.f64("wait_secs")?.unwrap_or(2.0).clamp(0.0, 60.0));
        let io = self.client.upgrade(&path, "ownlab-console").await?;
        let (mut r, mut w) = tokio::io::split(io);
        if let Some(input) = a.opt_str("input")? {
            w.write_all(input.as_bytes()).await?;
        }
        let mut out = Tail::new(a.max_bytes()?);
        let collect = async {
            let mut buf = vec![0u8; 4096];
            loop {
                match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => out.push(&buf[..n]),
                }
            }
        };
        let _ = tokio::time::timeout(wait, collect).await;
        Ok(if out.total == 0 {
            "(no output)".to_owned()
        } else {
            out.text()
        })
    }
}

fn name(s: &str) -> Result<Name> {
    Ok(s.parse()?)
}

fn q(s: &str) -> String {
    utf8_percent_encode(s, QUERY).to_string()
}

fn is_live(s: InstanceState) -> bool {
    !matches!(s, InstanceState::Exited | InstanceState::Failed)
}

fn pretty<T: Serialize>(v: &T) -> Result<String> {
    Ok(serde_json::to_string_pretty(v)?)
}

/// The last bytes of an output stream, keeping at most `max`.
struct Tail {
    buf: Vec<u8>,
    max: usize,
    total: usize,
}

impl Tail {
    fn new(max: usize) -> Self {
        Self {
            buf: Vec::new(),
            max,
            total: 0,
        }
    }

    fn push(&mut self, data: &[u8]) {
        self.total += data.len();
        self.buf.extend_from_slice(data);
        // Trim in batches, not on every push.
        if self.buf.len() > self.max * 2 {
            self.buf.drain(..self.buf.len() - self.max);
        }
    }

    fn text(&self) -> String {
        let kept = &self.buf[self.buf.len().saturating_sub(self.max)..];
        let text = String::from_utf8_lossy(kept);
        let dropped = self.total - kept.len();
        if dropped == 0 {
            text.into_owned()
        } else {
            format!("[{dropped} earlier bytes omitted]\n{text}")
        }
    }
}

/// A tool call's arguments.
#[derive(Debug)]
struct Args(Map<String, Value>);

impl Args {
    fn opt_str(&self, key: &str) -> Result<Option<&str>> {
        match self.0.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => bail!("`{key}` must be a string"),
        }
    }

    fn str(&self, key: &str) -> Result<&str> {
        self.opt_str(key)?
            .ok_or_else(|| anyhow!("`{key}` is required"))
    }

    fn bool(&self, key: &str) -> bool {
        self.0.get(key).and_then(Value::as_bool).unwrap_or(false)
    }

    fn u64(&self, key: &str) -> Result<Option<u64>> {
        match self.0.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v
                .as_u64()
                .map(Some)
                .ok_or_else(|| anyhow!("`{key}` must be a non-negative integer")),
        }
    }

    fn f64(&self, key: &str) -> Result<Option<f64>> {
        match self.0.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v
                .as_f64()
                .map(Some)
                .ok_or_else(|| anyhow!("`{key}` must be a number")),
        }
    }

    fn parse<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<T> {
        let v = self
            .0
            .get(key)
            .ok_or_else(|| anyhow!("`{key}` is required"))?;
        serde_json::from_value(v.clone()).with_context(|| format!("`{key}`"))
    }

    fn project(&self, default: &Name) -> Result<Name> {
        self.opt_str("project")?
            .map_or_else(|| Ok(default.clone()), name)
    }

    fn max_bytes(&self) -> Result<usize> {
        let n = self.u64("max_bytes")?.map_or(DEFAULT_MAX_BYTES, |n| {
            usize::try_from(n).unwrap_or(MAX_MAX_BYTES)
        });
        Ok(n.clamp(1, MAX_MAX_BYTES))
    }
}

// ---------------------------------------------------------------------------
// Tool catalogue
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    /// Only inspects.
    Read,
    /// Changes state, or runs something inside a workload.
    Write,
    /// Deletes, or hands out credentials.
    Destructive,
}

#[derive(Debug)]
struct Tool {
    name: &'static str,
    description: &'static str,
    effect: Effect,
    /// JSON Schema properties (without `project`), and the required ones.
    properties: fn() -> Value,
    required: &'static [&'static str],
    /// Whether the tool works on one project (and takes `project`).
    project: bool,
}

impl Tool {
    /// Whether the daemon lets a client with this access use it.
    fn allowed(&self, access: &Scope) -> bool {
        let level = match self.effect {
            Effect::Read => Level::Read,
            _ if self.name == "s3_credentials" => Level::Admin,
            _ => Level::Write,
        };
        access.level >= level
            && (access.projects.is_empty()
                || self.project
                // The last two take the project from the manifest.
                || matches!(self.name, "info" | "list_projects" | "diff" | "apply"))
    }

    fn describe(&self, default_project: &Name) -> Value {
        let mut properties = (self.properties)();
        if self.project {
            properties["project"] = json!({
                "type": "string",
                "description": format!("Project to operate on (default `{default_project}`)."),
            });
        }
        json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": {
                "type": "object",
                "properties": properties,
                "required": self.required,
            },
            "annotations": {
                "readOnlyHint": self.effect == Effect::Read,
                "destructiveHint": self.effect == Effect::Destructive,
                "openWorldHint": false,
            },
        })
    }
}

/// `old` with the fields in the `changes` argument replaced, or dropped if
/// they are null.
fn changed<T: Serialize + DeserializeOwned>(old: &T, a: &Args) -> Result<T> {
    let changes: Map<String, Value> = a.parse("changes")?;
    let mut spec = serde_json::to_value(old)?;
    let fields = spec.as_object_mut().context("a spec is an object")?;
    for (k, v) in changes {
        if v.is_null() {
            fields.remove(&k);
        } else {
            fields.insert(k, v);
        }
    }
    serde_json::from_value(spec).context("invalid changes")
}

/// Arguments of a tool that changes some fields of a `spec`, but not those
/// that are `fixed`.
fn changes(mut spec: Value, fixed: &[&str]) -> Value {
    if let Some(s) = spec.as_object_mut() {
        s.remove("required");
        s.insert(
            "description".into(),
            "The fields to change, each with its whole new value; null resets one to its \
             default. The others stay as they are."
                .into(),
        );
    }
    if let Some(p) = spec["properties"].as_object_mut() {
        p.retain(|k, _| !fixed.contains(&k.as_str()));
    }
    let mut args = resource_name();
    args["changes"] = spec;
    args
}

fn none() -> Value {
    json!({})
}

fn workload_name() -> Value {
    json!({ "name": { "type": "string", "description": "Workload name." } })
}

fn database_name() -> Value {
    json!({ "name": { "type": "string", "description": "Database name." } })
}

fn resource_name() -> Value {
    json!({ "name": { "type": "string", "description": "Resource name." } })
}

fn with_workload(extra: Value) -> Value {
    let mut p = workload_name();
    if let (Some(p), Value::Object(extra)) = (p.as_object_mut(), extra) {
        p.extend(extra);
    }
    p
}

const MAX_BYTES: &str = "Keep at most this many bytes of output, from the end (default 65536).";

fn workload_spec() -> Value {
    json!({
        "type": "object",
        "description": "The workload, with the fields of a `[[workload]]` table in ownlab.toml. \
                        Unknown fields are rejected.",
        "properties": {
            "name": { "type": "string" },
            "kind": { "enum": ["container", "vm"] },
            "image": { "type": "string", "description": "OCI reference (container), or http(s) URL or absolute host path of a raw/qcow2 disk image (vm)." },
            "command": { "type": "array", "items": { "type": "string" }, "description": "Overrides the image command (containers)." },
            "entrypoint": { "type": "array", "items": { "type": "string" }, "description": "Overrides the image entrypoint (containers)." },
            "cpus": { "type": "integer", "minimum": 1 },
            "memory": { "type": "string", "description": "e.g. \"512MiB\", \"2GiB\"." },
            "replicas": { "type": "integer", "minimum": 0 },
            "restart": { "enum": ["never", "on-failure", "always"] },
            "env": { "type": "object", "description": "Values are strings, or {\"secret\": \"<name>\"}." },
            "secrets": { "type": "array", "items": { "type": "string" } },
            "ports": { "type": "array", "items": { "type": "object", "properties": {
                "host": { "type": "integer" }, "guest": { "type": "integer" },
                "protocol": { "enum": ["tcp", "udp"] }, "bind": { "type": "string" } } } },
            "service": { "type": "object", "description": "Serve as a Tailscale Service (defined in the tailnet).", "properties": {
                "name": { "type": "string", "description": "Service name without `svc:`." },
                "endpoints": { "type": "array", "items": { "type": "string" }, "description": "type:port[:workload-port], type https, http or tcp, e.g. \"https:443:8080\"." },
                "app_caps": { "type": "array", "items": { "type": "string" }, "description": "App capabilities passed to HTTP(S) endpoints, e.g. \"example.com/cap/grafana\"." } } },
            "mounts": { "type": "array", "items": { "type": "object", "properties": {
                "volume": { "type": "string" }, "path": { "type": "string" }, "read_only": { "type": "boolean" } } } },
            "scratch": { "type": "object", "properties": { "size": { "type": "string" } } },
            "limits": { "type": "object", "properties": {
                "disk_bandwidth": { "type": "string" }, "disk_iops": { "type": "integer" },
                "network_bandwidth": { "type": "string" } } },
            "nested_containers": { "type": "boolean" },
            "idle": { "type": "string", "description": "Stop it after this long without connections, e.g. \"10m\", and start it for the next one. Needs `ports` or a `service`, and no other workload may connect to it." },
            "sockets": { "type": "array", "items": { "type": "object", "properties": {
                "name": { "type": "string" }, "path": { "type": "string" } } } },
            "schedule": { "type": "string", "description": "Cron expression; makes this a job." },
            "timezone": { "type": "string" },
            "concurrency": { "enum": ["allow", "forbid", "replace"] },
            "timeout": { "type": "string", "description": "e.g. \"30m\"." },
            "history": { "type": "integer" },
            "disk": { "type": "string", "description": "Root disk size (VMs)." },
            "ssh_keys": { "type": "array", "items": { "type": "string" } },
            "user_data": { "type": "string" },
        },
        "required": ["name", "kind", "image"],
    })
}

fn volume_spec() -> Value {
    json!({ "type": "object", "properties": {
                "name": { "type": "string" },
                "size": { "type": "string", "description": "e.g. \"20GiB\"." },
            }, "required": ["name", "size"] })
}

fn bucket_spec() -> Value {
    json!({ "type": "object", "properties": {
                "name": { "type": "string" },
                "quota": { "type": "string", "description": "e.g. \"10GiB\"." },
            }, "required": ["name"] })
}

fn database_spec() -> Value {
    json!({ "type": "object", "properties": {
                "name": { "type": "string" },
                "engine": { "type": "string", "enum": ["postgres", "timescaledb"],
                    "description": "postgres (default), or timescaledb: Postgres with the TimescaleDB extension. Fixed once created." },
                "image": { "type": "string", "description": "Default cgr.dev/chainguard/postgres:latest, or docker.io/timescale/timescaledb:latest-pg18 for timescaledb." },
                "cpus": { "type": "integer" },
                "memory": { "type": "string", "description": "e.g. \"2GiB\" (default 1GiB)." },
                "storage": { "type": "string", "description": "Data volume size (default 10GiB). It can be raised later, without a restart, but not lowered." },
                "user": { "type": "string", "description": "Superuser (default postgres)." },
                "database": { "type": "string", "description": "Initial database (default: the name with _ for -)." },
                "config": { "type": "object", "description": "Server settings, e.g. {\"max_connections\": 200}." },
                "env": { "type": "object", "description": "Server env: \"value\" or {\"secret\": \"NAME\"}." },
                "query_stats": { "type": "boolean", "description": "Load pg_stat_statements (default true)." },
                "backup": { "type": "object", "properties": {
                    "schedule": { "type": "string", "description": "Cron, e.g. \"0 3 * * *\"." },
                    "timezone": { "type": "string" },
                    "keep": { "type": "integer", "description": "Scheduled backups to keep (default 7)." },
                }, "required": ["schedule"] },
            }, "required": ["name"] })
}

static TOOLS: &[Tool] = &[
    Tool {
        name: "info",
        description: "Show the daemon's version, data directory, OIDC issuer, and S3 endpoint.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: false,
    },
    Tool {
        name: "list_projects",
        description: "List projects: every one that holds anything.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: false,
    },
    Tool {
        name: "delete_project",
        description: "Delete an empty project, clearing its job history and logs. Refused \
                      while it holds resources, trashed items, or database backups: delete \
                      or purge those first.",
        effect: Effect::Destructive,
        properties: none,
        required: &[],
        project: true,
    },
    Tool {
        name: "list_workloads",
        description: "List a project's workloads (containers, VMs, jobs) with their specs, \
                      instances, and states.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: true,
    },
    Tool {
        name: "get_workload",
        description: "Show one workload: its spec, instances (state, addresses, exit codes), \
                      next scheduled run, and warnings.",
        effect: Effect::Read,
        properties: workload_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "logs",
        description: "Read a workload's output (the newest instance unless `instance` is \
                      given), or its serial console log (kernel and init) with `serial`.",
        effect: Effect::Read,
        properties: || {
            with_workload(json!({
                "instance": { "type": "string", "description": "A specific instance, as get_workload lists them." },
                "serial": { "type": "boolean", "description": "The serial console log instead of application output." },
                "previous": { "type": "boolean", "description": "The instance before the newest, e.g. one that crashed." },
                "max_bytes": { "type": "integer", "minimum": 1, "description": MAX_BYTES },
            }))
        },
        required: &["name"],
        project: true,
    },
    Tool {
        name: "list_runs",
        description: "List a scheduled job's past and current runs.",
        effect: Effect::Read,
        properties: workload_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "stats",
        description: "Sample CPU time, memory, network, and disk counters of running instances.",
        effect: Effect::Read,
        properties: || json!({ "all_projects": { "type": "boolean", "description": "Every project, not just one." } }),
        required: &[],
        project: true,
    },
    Tool {
        name: "events",
        description: "Recent lifecycle events and changes (instances starting, exiting, \
                      resources changing), oldest first.",
        effect: Effect::Read,
        properties: || {
            json!({
                "tail": { "type": "integer", "minimum": 0, "description": "How many recent events (default 50)." },
                "all_projects": { "type": "boolean", "description": "Every project, not just one." },
            })
        },
        required: &[],
        project: true,
    },
    Tool {
        name: "tailnet_status",
        description: "Show the daemon's Tailscale node and what it exposes.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: false,
    },
    Tool {
        name: "get_policy",
        description: "Show the project's policy: who may talk to whom.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: true,
    },
    Tool {
        name: "check_policy",
        description: "Check a policy text against the project without saving it; returns its \
                      problems by line (empty when it is fine).",
        effect: Effect::Read,
        properties: || json!({ "source": { "type": "string" } }),
        required: &["source"],
        project: true,
    },
    Tool {
        name: "list_volumes",
        description: "List a project's persistent volumes and what they are attached to.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: true,
    },
    Tool {
        name: "list_buckets",
        description: "List a project's S3 buckets, their usage, and grants.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: true,
    },
    Tool {
        name: "list_secrets",
        description: "List a project's secrets (names and update times, never values).",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: true,
    },
    Tool {
        name: "list_trash",
        description: "List a project's deleted volumes and buckets. Their data is kept until \
                      purged; restore_trashed brings one back.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: true,
    },
    Tool {
        name: "export",
        description: "Export a project's desired state as an ownlab.toml manifest.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: true,
    },
    Tool {
        name: "diff",
        description: "Show what applying a manifest would change, without changing anything.",
        effect: Effect::Read,
        properties: || {
            json!({
                "manifest": { "type": "string", "description": "ownlab.toml contents. Its `project` key picks the project." },
                "prune": { "type": "boolean", "description": "Also show deletions of resources the manifest doesn't mention." },
            })
        },
        required: &["manifest"],
        project: false,
    },
    Tool {
        name: "create_workload",
        description: "Create a workload and start it: a container (OCI image in a microVM), \
                      a VM (cloud disk image), or, with `schedule`, a cron job.",
        effect: Effect::Write,
        properties: || json!({ "spec": workload_spec() }),
        required: &["spec"],
        project: true,
    },
    Tool {
        name: "update_workload",
        description: "Change some fields of a workload. Running instances are replaced when the \
                      change needs it.",
        effect: Effect::Write,
        properties: || changes(workload_spec(), &["name", "kind"]),
        required: &["name", "changes"],
        project: true,
    },
    Tool {
        name: "start_workload",
        description: "Start a stopped (or completed) workload.",
        effect: Effect::Write,
        properties: workload_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "stop_workload",
        description: "Stop a workload's instances without deleting it.",
        effect: Effect::Write,
        properties: workload_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "delete_workload",
        description: "Delete a workload and its ephemeral storage (volumes are kept).",
        effect: Effect::Destructive,
        properties: || {
            with_workload(json!({
                "force": { "type": "boolean", "description": "Delete it even if it is running." },
            }))
        },
        required: &["name"],
        project: true,
    },
    Tool {
        name: "set_policy",
        description: "Replace the project's policy (the whole text; get_policy first). Applies \
                      to running instances without a restart. Refused with its problems if any \
                      rule doesn't parse or names what the project doesn't have.",
        effect: Effect::Write,
        properties: || json!({ "source": { "type": "string" } }),
        required: &["source"],
        project: true,
    },
    Tool {
        name: "trigger_job",
        description: "Start a run of a scheduled job now.",
        effect: Effect::Write,
        properties: workload_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "exec",
        description: "Run a command in a running container instance and return its exit code, \
                      stdout, and stderr. Not for VMs (use console).",
        effect: Effect::Write,
        properties: || {
            with_workload(json!({
                "command": { "type": "array", "items": { "type": "string" }, "minItems": 1,
                             "description": "argv, e.g. [\"sh\", \"-c\", \"ls /\"]." },
                "stdin": { "type": "string", "description": "Input for the command." },
                "instance": { "type": "string", "description": "A specific instance (default: the newest running one)." },
                "timeout_secs": { "type": "integer", "minimum": 1, "description": "Give up waiting after this long (default 120)." },
                "max_bytes": { "type": "integer", "minimum": 1, "description": MAX_BYTES },
            }))
        },
        required: &["name", "command"],
        project: true,
    },
    Tool {
        name: "console",
        description: "Type into a VM's serial console and return what it prints over the next \
                      `wait_secs`. Send \"\\n\" as input to see a prompt; end commands with \"\\n\".",
        effect: Effect::Write,
        properties: || {
            with_workload(json!({
                "input": { "type": "string", "description": "Bytes to type (may be empty)." },
                "wait_secs": { "type": "number", "minimum": 0, "maximum": 60, "description": "How long to collect output (default 2)." },
                "max_bytes": { "type": "integer", "minimum": 1, "description": MAX_BYTES },
            }))
        },
        required: &["name"],
        project: true,
    },
    Tool {
        name: "create_volume",
        description: "Create a persistent volume to mount into workloads.",
        effect: Effect::Write,
        properties: || json!({ "spec": volume_spec() }),
        required: &["spec"],
        project: true,
    },
    Tool {
        name: "update_volume",
        description: "Change a volume: make it larger. It can't shrink.",
        effect: Effect::Write,
        properties: || changes(volume_spec(), &["name"]),
        required: &["name", "changes"],
        project: true,
    },
    Tool {
        name: "delete_volume",
        description: "Delete a volume. Its data is kept in the project's trash (list_trash) \
                      until purged (purge_trashed), and restore_trashed brings it back.",
        effect: Effect::Write,
        properties: resource_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "create_bucket",
        description: "Create an S3 bucket. Workloads use it once the policy \
                      allows it (`app -> bucket:<name> (read-write)`).",
        effect: Effect::Write,
        properties: || json!({ "spec": bucket_spec() }),
        required: &["spec"],
        project: true,
    },
    Tool {
        name: "update_bucket",
        description: "Change a bucket's quota.",
        effect: Effect::Write,
        properties: || changes(bucket_spec(), &["name"]),
        required: &["name", "changes"],
        project: true,
    },
    Tool {
        name: "delete_bucket",
        description: "Delete a bucket. Its objects are kept in the project's trash \
                      (list_trash) until purged (purge_trashed), and restore_trashed brings it \
                      back.",
        effect: Effect::Write,
        properties: resource_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "list_snapshots",
        description: "List a project's snapshots of instances, newest first.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: true,
    },
    Tool {
        name: "take_snapshot",
        description: "Save a running instance with its memory, disk, and volumes, to go back to \
                      (restore_snapshot) or start copies from (fork_workload). It is paused \
                      meanwhile. Not for databases, which have backups, or jobs.",
        effect: Effect::Write,
        properties: || {
            json!({
                "workload": { "type": "string", "description": "The workload to save." },
                "name": { "type": "string", "description": "What to call the snapshot." },
                "instance": { "type": "string", "description": "Which instance, if the workload has several." },
            })
        },
        required: &["workload"],
        project: true,
    },
    Tool {
        name: "restore_snapshot",
        description: "Take a workload back to a snapshot. What it did since is lost, but for \
                      its volumes' data, which goes to the trash (list_trash).",
        effect: Effect::Destructive,
        properties: || json!({ "snapshot": { "type": "string", "description": "Name from list_snapshots." } }),
        required: &["snapshot"],
        project: true,
    },
    Tool {
        name: "fork_workload",
        description: "Start a copy of a running instance (`workload`), or of a `snapshot`, as a \
                      new workload with copies of its volumes. A container goes on from the \
                      same memory; a VM boots from the copied disk. Published ports aren't \
                      copied, and the policy applies to the new name.",
        effect: Effect::Write,
        properties: || {
            json!({
                "name": { "type": "string", "description": "The new workload's name." },
                "workload": { "type": "string", "description": "The workload to copy, unless `snapshot` is given." },
                "instance": { "type": "string", "description": "Which instance, if the workload has several." },
                "snapshot": { "type": "string", "description": "The snapshot to copy instead (list_snapshots)." },
            })
        },
        required: &["name"],
        project: true,
    },
    Tool {
        name: "delete_snapshot",
        description: "Delete a snapshot for good.",
        effect: Effect::Destructive,
        properties: || json!({ "snapshot": { "type": "string", "description": "Name from list_snapshots." } }),
        required: &["snapshot"],
        project: true,
    },
    Tool {
        name: "restore_trashed",
        description: "Bring a deleted volume or bucket back with its data, by trash ID \
                      (list_trash).",
        effect: Effect::Write,
        properties: || {
            json!({
                "id": { "type": "string", "description": "Trash ID from list_trash." },
                "name": { "type": "string", "description": "Restore under this name instead of its own." },
            })
        },
        required: &["id"],
        project: true,
    },
    Tool {
        name: "purge_trashed",
        description: "Delete a deleted volume's or bucket's data for good, by trash ID \
                      (list_trash). This cannot be undone.",
        effect: Effect::Destructive,
        properties: || json!({ "id": { "type": "string", "description": "Trash ID from list_trash." } }),
        required: &["id"],
        project: true,
    },
    Tool {
        name: "list_databases",
        description: "List a project's managed databases (Postgres): state, version, where \
                      workloads connect, data size, backups.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: true,
    },
    Tool {
        name: "get_database",
        description: "Show a managed database.",
        effect: Effect::Read,
        properties: database_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "database_stats",
        description: "A database server's stats from SQL: rates over the last hour \
                      (transactions, rows, cache hits, WAL, connections), its databases, \
                      client sessions and their queries, the largest tables, and the \
                      costliest statements (pg_stat_statements).",
        effect: Effect::Read,
        properties: database_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "create_database",
        description: "Create a managed Postgres database: its own microVM and volume, a \
                      generated password. Workloads the policy lets in (`app -> <name>:5432`) \
                      connect to `<name>.<project>.ownlab.internal:5432`; its URL is in secret \
                      `<name>-url` (pass it as env `DATABASE_URL` with that secret).",
        effect: Effect::Write,
        properties: || json!({ "spec": database_spec() }),
        required: &["spec"],
        project: true,
    },
    Tool {
        name: "update_database",
        description: "Change some fields of a database. Its server restarts when the change \
                      needs it.",
        effect: Effect::Write,
        properties: || changes(database_spec(), &["name", "engine", "user", "database"]),
        required: &["name", "changes"],
        project: true,
    },
    Tool {
        name: "delete_database",
        description: "Delete a database. Its data volume is kept in the project's trash \
                      (list_trash) until purged; its backups are kept.",
        effect: Effect::Write,
        properties: database_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "list_backups",
        description: "List backups, of one database or of every database of the project.",
        effect: Effect::Read,
        properties: || json!({ "database": { "type": "string", "description": "Only this database's." } }),
        required: &[],
        project: true,
    },
    Tool {
        name: "backup_database",
        description: "Back up a running database now (pg_dump of each of its databases plus \
                      roles, taken live) and wait for it.",
        effect: Effect::Write,
        properties: database_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "restore_database",
        description: "Replace all of a database's data with a backup's (from any database of \
                      the project). Clients are cut off until it is done. Its current data is \
                      backed up first, and its old volume is kept in the trash.",
        effect: Effect::Destructive,
        properties: || {
            json!({
                "name": { "type": "string", "description": "Database to restore into." },
                "backup": { "type": "string", "description": "Backup ID from list_backups." },
            })
        },
        required: &["name", "backup"],
        project: true,
    },
    Tool {
        name: "delete_backup",
        description: "Delete a backup's files for good.",
        effect: Effect::Destructive,
        properties: || json!({ "backup": { "type": "string", "description": "Backup ID." } }),
        required: &["backup"],
        project: true,
    },
    Tool {
        name: "set_secret",
        description: "Create or update a secret. Workloads read granted secrets from the \
                      metadata service or env.",
        effect: Effect::Write,
        properties: || {
            json!({
                "name": { "type": "string" },
                "value": { "type": "string" },
            })
        },
        required: &["name", "value"],
        project: true,
    },
    Tool {
        name: "delete_secret",
        description: "Delete a secret.",
        effect: Effect::Destructive,
        properties: resource_name,
        required: &["name"],
        project: true,
    },
    Tool {
        name: "apply",
        description: "Converge a project to an ownlab.toml manifest: create and update what it \
                      describes and, with `prune`, delete what it doesn't. New secrets need \
                      their value in `secrets`: `from_env`/`from_file` aren't read.",
        effect: Effect::Destructive,
        properties: || {
            json!({
                "manifest": { "type": "string", "description": "ownlab.toml contents. Its `project` key picks the project." },
                "prune": { "type": "boolean", "description": "Delete resources the manifest doesn't mention." },
                "dry_run": { "type": "boolean", "description": "Only show the plan." },
                "secrets": { "type": "object", "additionalProperties": { "type": "string" },
                             "description": "Secret values by name. A secret that exists keeps its value without one." },
            })
        },
        required: &["manifest"],
        project: false,
    },
    Tool {
        name: "registry_status",
        description: "Show the built-in OCI registry: its endpoints, repositories, and tags. \
                      Workloads run images from it as registry.ownlab.internal/REPO:TAG.",
        effect: Effect::Read,
        properties: none,
        required: &[],
        project: false,
    },
    Tool {
        name: "delete_image",
        description: "Delete an image from the built-in registry: `REPO:TAG` deletes the tag, \
                      `REPO@sha256:...` the image and its tags.",
        effect: Effect::Destructive,
        properties: || json!({ "reference": { "type": "string", "description": "e.g. \"team/app:v1\"." } }),
        required: &["reference"],
        project: false,
    },
    Tool {
        name: "registry_gc",
        description: "Delete registry layers no image refers to any more (ones pushed in the \
                      last hour are kept).",
        effect: Effect::Destructive,
        properties: none,
        required: &[],
        project: false,
    },
    Tool {
        name: "s3_credentials",
        description: "Get the operator's S3 endpoint and admin credentials (full access to \
                      every bucket).",
        effect: Effect::Destructive,
        properties: none,
        required: &[],
        project: false,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    fn server(scope: &str) -> Server {
        Server::new(
            Client::new("/nonexistent/ownlab.sock"),
            scope.parse().unwrap(),
        )
    }

    fn offered(scope: &str) -> Vec<&'static str> {
        server(scope).tools().map(|t| t.name).collect()
    }

    #[tokio::test]
    async fn tool_names_are_unique_and_dispatched() {
        let mut names: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), TOOLS.len());
        // Every tool reaches the API (and fails: there is none), rather
        // than falling through to "unknown tool".
        let s = server("admin");
        for t in TOOLS {
            let e = s.call(t.name, &Args(Map::new())).await.unwrap_err();
            assert!(!e.to_string().contains("unknown tool"), "{}: {e}", t.name);
        }
    }

    #[test]
    fn schemas_declare_their_required_fields() {
        for t in TOOLS {
            let d = t.describe(&"default".parse().unwrap());
            for r in t.required {
                assert!(
                    d["inputSchema"]["properties"].get(r).is_some(),
                    "{}: `{r}` is required but not described",
                    t.name
                );
            }
        }
    }

    #[test]
    fn offers_what_its_access_allows() {
        assert_eq!(offered("admin").len(), TOOLS.len());
        assert!(offered("write").contains(&"exec"));
        assert!(!offered("write").contains(&"s3_credentials"));
        assert!(offered("read").contains(&"logs"));
        for hidden in ["exec", "apply", "delete_workload"] {
            assert!(!offered("read").contains(&hidden), "{hidden}");
            let call = json!({ "name": hidden });
            assert_eq!(server("read").find(&call).unwrap_err().code, INVALID_PARAMS);
        }
        let shop = offered("write project:shop");
        assert!(shop.contains(&"apply") && shop.contains(&"info"));
        assert!(!shop.contains(&"registry_gc"));
    }

    #[test]
    fn works_in_the_only_project_it_may() {
        assert_eq!(server("write project:shop").project.as_str(), "shop");
        assert_eq!(
            server("write project:shop project:blog").project.as_str(),
            "default"
        );
        assert!(
            server("read project:shop")
                .instructions()
                .contains("read access to only")
        );
    }

    #[test]
    fn updates_keep_other_fields() {
        let old: DatabaseSpec =
            serde_json::from_value(json!({ "name": "db", "cpus": 2, "memory": "2GiB" })).unwrap();
        let change = |c: Value| {
            let args = json!({ "changes": c });
            changed(&old, &Args(args.as_object().unwrap().clone()))
        };
        let new = change(json!({ "cpus": 4 })).unwrap();
        assert_eq!((new.cpus, new.memory), (4, old.memory));
        let default: DatabaseSpec = serde_json::from_value(json!({ "name": "db" })).unwrap();
        assert_eq!(
            change(json!({ "memory": null })).unwrap().memory,
            default.memory
        );
        assert!(change(json!({ "cpu": 4 })).is_err());
        let args = changes(database_spec(), &["name"]);
        assert!(args["changes"]["properties"].get("name").is_none());
        assert!(args["changes"].get("required").is_none());
    }

    #[test]
    fn speaks_both_kinds_of_revisions() {
        let headers = |all: &[(&'static str, &str)]| -> HeaderMap {
            all.iter()
                .map(|(k, v)| (k.parse().unwrap(), v.parse().unwrap()))
                .collect()
        };
        let modern = |v: &str| json!({ "name": "logs", "_meta": { META_VERSION: v } });
        let code = |h: &HeaderMap, p: &Value| {
            is_current(h, "tools/call", p).map_err(|e| (e.status.as_u16(), e.code))
        };
        let full = [
            ("mcp-protocol-version", CURRENT),
            ("mcp-method", "tools/call"),
            ("mcp-name", "logs"),
        ];
        assert_eq!(code(&headers(&full), &modern(CURRENT)), Ok(true));
        let mut encoded = full;
        encoded[2].1 = "=?base64?bG9ncw==?=";
        assert_eq!(code(&headers(&encoded), &modern(CURRENT)), Ok(true));
        let mut other = full;
        other[2].1 = "exec";
        for h in [&full[..1], &full[1..], &full[..2], &other] {
            assert_eq!(
                code(&headers(h), &modern(CURRENT)),
                Err((400, HEADER_MISMATCH))
            );
        }
        assert_eq!(
            code(&headers(&full), &json!({ "name": "logs" })),
            Err((400, HEADER_MISMATCH))
        );
        assert_eq!(
            code(&headers(&full), &modern("2030-01-01")),
            Err((400, UNSUPPORTED_VERSION))
        );

        let legacy = json!({ "name": "logs" });
        assert_eq!(code(&headers(&[]), &legacy), Ok(false));
        let h = headers(&[("mcp-protocol-version", "2025-06-18")]);
        assert_eq!(code(&h, &legacy), Ok(false));
        let h = headers(&[("mcp-protocol-version", "2030-01-01")]);
        assert_eq!(code(&h, &legacy), Err((400, UNSUPPORTED_VERSION)));
    }

    #[test]
    fn introduces_itself() {
        let s = server("write");
        let d = s.about("server/discover", &Value::Null, true).unwrap();
        assert_eq!(d["supportedVersions"], json!([CURRENT]));
        assert_eq!(d["resultType"], "complete");
        assert_eq!(d["cacheScope"], "private");
        let init = |v: &str| {
            s.about("initialize", &json!({ "protocolVersion": v }), false)
                .unwrap()["protocolVersion"]
                .clone()
        };
        assert_eq!(init("2024-11-05"), "2024-11-05");
        assert_eq!(init("1999-01-01"), EARLIER[0]);
        let e = s.about("initialize", &Value::Null, true).unwrap_err();
        assert_eq!((e.status.as_u16(), e.code), (404, METHOD_NOT_FOUND));
    }

    /// Send `msg` as a read-only client of an API that has one project.
    async fn post(msg: &str, headers: &[(&'static str, &str)]) -> (u16, String) {
        let projects = |Extension(c): Extension<Caller>| async move {
            Json(vec![format!("{}-project", c.scope.level)])
        };
        let api = Router::new().route("/v1/projects", axum::routing::get(projects));
        let caller = Caller {
            client: Some("test".into()),
            scope: "read".parse().unwrap(),
        };
        let headers = headers
            .iter()
            .map(|(k, v)| (k.parse().unwrap(), v.parse().unwrap()))
            .collect();
        let body = Bytes::from(msg.to_owned());
        let r = receive(State(api), Extension(caller), headers, body).await;
        let status = r.status().as_u16();
        let body = r.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn calls_the_api_as_the_caller() {
        let call =
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_projects"}}"#;
        let (status, body) = post(call, &[]).await;
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!((status, &v["id"]), (200, &json!(7)));
        assert_eq!(v["result"]["isError"], false);
        let text = v["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("read-project"), "{text}");

        let accept = ("accept", "application/json, text/event-stream");
        let (status, body) = post(call, &[accept]).await;
        assert_eq!(status, 200);
        let data = body.lines().find_map(|l| l.strip_prefix("data: ")).unwrap();
        assert_eq!(serde_json::from_str::<Value>(data).unwrap(), v);
    }

    #[tokio::test]
    async fn takes_one_message_at_a_time() {
        let status = async |msg: &str| post(msg, &[]).await.0;
        let note = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert_eq!(status(note).await, 202);
        for bad in ["{", "[]", "{}", "7"] {
            assert_eq!(status(bad).await, 400, "{bad}");
        }
    }

    #[test]
    fn tail_keeps_the_end() {
        let mut t = Tail::new(4);
        for chunk in [&b"abc"[..], b"defg", b"hij"] {
            t.push(chunk);
        }
        assert_eq!(t.text(), "[6 earlier bytes omitted]\nghij");
    }

    /// The model is `proofs/Ownlab/Edges.lean`.
    #[test]
    fn revisions_are_told_apart_as_the_model_says() {
        for line in include_str!("../testdata/revisions.txt").lines().skip(2) {
            let w: Vec<Option<&str>> = line.split(' ').map(|w| (w != "-").then_some(w)).collect();
            let mut headers = HeaderMap::new();
            for (key, value) in [("mcp-protocol-version", w[0]), ("mcp-method", w[1])] {
                if let Some(value) = value {
                    headers.insert(key, value.parse().unwrap());
                }
            }
            if let Some(name) = w[2] {
                // Some clients always encode it.
                let coded = base64::engine::general_purpose::STANDARD.encode(name);
                let value = if line.len() % 2 == 0 {
                    name.into()
                } else {
                    format!("=?base64?{coded}?=")
                };
                headers.insert("mcp-name", value.parse().unwrap());
            }
            let mut params = json!({});
            if let Some(v) = w[3] {
                params["_meta"] = json!({ META_VERSION: v });
            }
            if let Some(name) = w[5] {
                params["name"] = name.into();
            }
            let got = match is_current(&headers, w[4].unwrap(), &params) {
                Ok(true) => "current",
                Ok(false) => "earlier",
                Err(e) if e.code == HEADER_MISMATCH => "mismatch",
                Err(e) if e.code == UNSUPPORTED_VERSION => "unsupported",
                Err(e) => panic!("{e:?}"),
            };
            assert_eq!(Some(got), w[6], "{line}");
        }
    }
}
