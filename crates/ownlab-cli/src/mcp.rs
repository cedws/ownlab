//! `ownlab mcp`: a Model Context Protocol server on stdin/stdout.
//!
//! It lets an AI agent drive ownlab the way the CLI does: every tool is a
//! call to the daemon's API, so the agent can do exactly what the user
//! running `ownlab mcp` can, and nothing more. Nothing runs unless an agent
//! is configured to start it; `--read-only` offers only the tools that
//! inspect.
//!
//! On the daemon's own machine that goes over its socket, which needs no
//! sign-in. For a daemon elsewhere (`ownlab --host NAME mcp`) it uses what
//! `ownlab login` was given, which the daemon enforces: an agent gets less
//! than its user by signing in for it apart, e.g. with `--read-only
//! --only shop --as agent`. Only tools that access allows are offered.
//!
//! The transport is MCP's stdio transport: one JSON-RPC message per line.
//! Only the server side of the tools capability is implemented; requests
//! are answered concurrently, so a slow `exec` doesn't hold up a `logs`.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use http_body_util::BodyExt;
use ownlab_api::Manifest;
use ownlab_api::api::{
    ApplyRequest, ApplyResponse, BackupStatus, BackupView, BucketView, DaemonInfo, DatabaseStats,
    DatabaseView, JobRun, PolicyParse, PolicySource, PolicyView, RestoreBackupRequest,
    RestoreReport, RestoreRequest, S3Credentials, SecretValue, SecretView, TrashedView, VolumeView,
    WorkloadView,
};
use ownlab_api::auth::{Level, Scope, WhoAmI};
use ownlab_api::guest::frame;
use ownlab_api::name::Name;
use ownlab_api::resource::{BucketSpec, DatabaseSpec, VolumeSpec, WorkloadSpec};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{OnceCell, mpsc};

use crate::{Ctx, is_live, name, q, resolve_secrets};

/// Protocol revisions this server speaks, newest first.
const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Most output a tool returns from logs, exec, or a console (per stream).
const DEFAULT_MAX_BYTES: usize = 64 << 10;
const MAX_MAX_BYTES: usize = 1 << 20;

const INSTRUCTIONS: &str = "\
ownlab is a rootless cloud in a box: containers (OCI images in \
microVMs), full VMs (cloud disk images), managed Postgres databases, volumes, \
S3 buckets, secrets, and scheduled jobs. Resources live in projects; every tool takes an \
optional `project`, defaulting to the one this server was started with.

Networking is deny by default: each project has a policy, one rule per line, \
and nothing it doesn't allow is possible. `api -> db:5432` (TCP unless `/udp`), \
`{web, api} <-> {web, api}` (both ways, any port), `api -> internet: \
pypi.org:443, *:53/udp`, `api -> bucket:uploads (read-write)`, `tailnet -> \
api:443`, `* -> metrics:9100` (every workload and database). Read it with \
`get_policy`, check a change with `check_policy`, save it with `set_policy`; \
changes apply to running instances without restarting them.

Workload specs use the field names of a `[[workload]]` table in \
`ownlab.toml`. The `update_*` tools change some fields of what exists and \
keep the others. To change several things at once, `export` the project, edit \
the manifest, `diff` it, then `apply` it. `apply` without `prune` never \
deletes anything.

Containers support `exec`; VMs have a serial `console` instead.";

/// Serve MCP on stdin/stdout until stdin closes.
pub async fn serve(ctx: Ctx, read_only: bool) -> Result<()> {
    let server = Arc::new(Server {
        ctx,
        read_only,
        access: OnceCell::new(),
    });
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    // stdout carries only protocol messages, one per line, from this task.
    let writer = tokio::spawn(async move {
        let mut out = tokio::io::stdout();
        while let Some(msg) = rx.recv().await {
            let mut line = serde_json::to_vec(&msg).unwrap_or_default();
            line.push(b'\n');
            if out.write_all(&line).await.is_err() || out.flush().await.is_err() {
                break;
            }
        }
    });
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let _ = tx.send(rpc_error(
                    &Value::Null,
                    -32700,
                    &format!("parse error: {e}"),
                ));
                continue;
            }
        };
        let (server, tx) = (server.clone(), tx.clone());
        tokio::spawn(async move {
            if let Some(reply) = server.handle(msg).await {
                let _ = tx.send(reply);
            }
        });
    }
    // Let requests in flight answer before exiting.
    drop(tx);
    let _ = writer.await;
    Ok(())
}

fn rpc_result(id: &Value, result: Value) -> Value {
    let mut msg = json!({ "jsonrpc": "2.0", "id": id });
    msg["result"] = result;
    msg
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

struct Server {
    ctx: Ctx,
    read_only: bool,
    /// What the daemon lets this server do, once it was asked.
    access: OnceCell<Scope>,
}

impl Server {
    /// What the daemon lets this server do. Only sorts out what to offer, so
    /// if that can't be known now, everything: the daemon has the last word.
    async fn access(&self) -> Scope {
        let ask = self.access.get_or_try_init(async || {
            let who = self.ctx.client.get::<WhoAmI>("/v1/whoami").await?;
            anyhow::Ok(who.scope)
        });
        match tokio::time::timeout(Duration::from_secs(10), ask).await {
            Ok(Ok(scope)) => scope.clone(),
            _ => Scope::ALL,
        }
    }

    /// Where this server's ownlab is, for the agent.
    async fn instructions(&self) -> String {
        let place = match self.ctx.client.remote_url() {
            None => "It runs on this machine.".to_owned(),
            Some(url) => {
                let scope = self.access().await;
                let limit = if scope.projects.is_empty() {
                    String::new()
                } else {
                    let names: Vec<&str> = scope.projects.iter().map(Name::as_str).collect();
                    format!(" to only these projects: {}", names.join(", "))
                };
                format!(
                    "It runs on another machine, {url}: host paths and ports are that \
                     machine's. You have {} access{limit}.",
                    scope.level
                )
            }
        };
        format!("{INSTRUCTIONS}\n\n{place}")
    }

    /// Answer one message; `None` for notifications and responses.
    async fn handle(&self, msg: Value) -> Option<Value> {
        let Some(obj) = msg.as_object() else {
            return Some(rpc_error(
                &Value::Null,
                -32600,
                "expected a JSON-RPC object",
            ));
        };
        let method = obj.get("method").and_then(Value::as_str)?;
        // Notifications (initialized, cancelled, ...) need no answer.
        let id = obj.get("id")?;
        let params = obj.get("params").cloned().unwrap_or(Value::Null);
        Some(match method {
            "initialize" => {
                let wanted = params.get("protocolVersion").and_then(Value::as_str);
                let version = wanted
                    .filter(|v| PROTOCOL_VERSIONS.contains(v))
                    .unwrap_or(PROTOCOL_VERSIONS[0]);
                rpc_result(
                    id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": { "tools": { "listChanged": false } },
                        "serverInfo": {
                            "name": "ownlab",
                            "title": "ownlab",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                        "instructions": self.instructions().await,
                    }),
                )
            }
            "ping" => rpc_result(id, json!({})),
            "tools/list" => {
                let access = self.access().await;
                let tools: Vec<Value> = self
                    .tools()
                    .filter(|t| t.allowed(&access))
                    .map(|t| t.describe(&self.ctx.project))
                    .collect();
                rpc_result(id, json!({ "tools": tools }))
            }
            "tools/call" => {
                let Some(tool) = params.get("name").and_then(Value::as_str) else {
                    return Some(rpc_error(id, -32602, "missing tool name"));
                };
                if !self.tools().any(|t| t.name == tool) {
                    return Some(rpc_error(id, -32602, &format!("unknown tool `{tool}`")));
                }
                let args = Args(
                    params
                        .get("arguments")
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default(),
                );
                let (text, is_error) = match self.call(tool, &args).await {
                    Ok(text) => (text, false),
                    Err(e) => (format!("{e:#}"), true),
                };
                rpc_result(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": is_error,
                    }),
                )
            }
            _ => rpc_error(id, -32601, &format!("method `{method}` not found")),
        })
    }

    /// The tools this server has.
    fn tools(&self) -> impl Iterator<Item = &'static Tool> {
        let read_only = self.read_only;
        TOOLS
            .iter()
            .filter(move |t| !read_only || t.effect == Effect::Read)
    }

    fn path(&self, args: &Args, rest: &str) -> Result<String> {
        Ok(format!("/v1/projects/{}{rest}", args.project(&self.ctx)?))
    }

    async fn call(&self, tool: &str, a: &Args) -> Result<String> {
        let c = &self.ctx.client;
        match tool {
            "info" => pretty(&c.get::<DaemonInfo>("/v1/info").await?),
            "list_projects" => pretty(&c.get::<Vec<Name>>("/v1/projects").await?),
            "delete_project" => {
                let path = self.path(a, "")?;
                c.delete(&path).await?;
                Ok(format!("deleted project {}", a.project(&self.ctx)?))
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
                    format!("/v1/stats?project={}", q(a.project(&self.ctx)?.as_str()))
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
        let mut body = self.ctx.client.stream(&path).await?;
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
            path.push_str(&format!("&project={}", q(a.project(&self.ctx)?.as_str())));
        }
        let mut body = self.ctx.client.stream(&path).await?;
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
        // Secret sources resolve as for `ownlab apply` run where this server
        // runs; values given directly take precedence.
        let mut secrets = resolve_secrets(&manifest, std::path::Path::new("."))?;
        if let Some(given) = a.0.get("secrets") {
            let given: std::collections::BTreeMap<Name, String> =
                serde_json::from_value(given.clone()).context("secrets")?;
            secrets.extend(given);
        }
        let req = ApplyRequest {
            manifest,
            secrets,
            prune: a.bool("prune"),
            dry_run,
        };
        let resp: ApplyResponse = self.ctx.client.post("/v1/apply", &req).await?;
        let mut out = String::new();
        if resp.changes.is_empty() {
            out.push_str("no changes\n");
        }
        for c in &resp.changes {
            out.push_str(&format!(
                "{} {} {}\n",
                crate::kebab(&c.action),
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

        let io = self.ctx.client.upgrade(&path, "ownlab-exec").await?;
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
        let feeder = tokio::spawn(async move {
            let _ = w.write_all(&input).await;
            // Keep the write half open until the session ends.
            std::future::pending::<()>().await;
        });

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
        let outcome = tokio::time::timeout(timeout, read).await;
        feeder.abort();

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
        let io = self.ctx.client.upgrade(&path, "ownlab-console").await?;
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

    fn project(&self, ctx: &Ctx) -> Result<Name> {
        self.opt_str("project")?
            .map_or_else(|| Ok(ctx.project.clone()), name)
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
                "storage": { "type": "string", "description": "Data volume size, fixed once created (default 10GiB)." },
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
                      connect to `<name>.<network>.ownlab.internal:5432`; its URL is in secret \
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
                      describes and, with `prune`, delete what it doesn't. Secrets with \
                      `from_env`/`from_file` are read where this server runs.",
        effect: Effect::Destructive,
        properties: || {
            json!({
                "manifest": { "type": "string", "description": "ownlab.toml contents. Its `project` key picks the project." },
                "prune": { "type": "boolean", "description": "Delete resources the manifest doesn't mention." },
                "dry_run": { "type": "boolean", "description": "Only show the plan." },
                "secrets": { "type": "object", "additionalProperties": { "type": "string" },
                             "description": "Secret values by name, overriding the manifest's sources." },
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

    fn server(read_only: bool) -> Server {
        Server {
            ctx: Ctx {
                client: ownlab_client::Client::new("/nonexistent/ownlab.sock"),
                project: "default".parse().unwrap(),
                output: crate::Output::Json,
            },
            read_only,
            access: OnceCell::new(),
        }
    }

    fn call(s: &Server, msg: &Value) -> Option<Value> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(s.handle(msg.clone()))
    }

    #[test]
    fn tool_names_are_unique_and_dispatched() {
        let mut names: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), TOOLS.len());
        // Every tool reaches the daemon (and fails: there is none), rather
        // than falling through to "unknown tool".
        let s = server(false);
        for t in TOOLS {
            let reply = call(
                &s,
                &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": t.name, "arguments": {}}}),
            )
            .unwrap();
            let text = reply["result"]["content"][0]["text"].as_str().unwrap();
            assert!(!text.contains("unknown tool"), "{}: {text}", t.name);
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
    fn read_only_hides_tools_that_change_things() {
        let s = server(true);
        let reply = call(
            &s,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .unwrap();
        let names: Vec<&str> = reply["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"logs"));
        for hidden in ["exec", "apply", "delete_workload", "s3_credentials"] {
            assert!(!names.contains(&hidden), "{hidden} offered read-only");
        }
        let reply = call(
            &s,
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "exec", "arguments": {}}}),
        )
        .unwrap();
        assert_eq!(reply["error"]["code"], -32602);
    }

    #[test]
    fn offers_what_its_access_allows() {
        let offered = |scope: &str| -> Vec<&str> {
            let scope = scope.parse().unwrap();
            TOOLS
                .iter()
                .filter(|t| t.allowed(&scope))
                .map(|t| t.name)
                .collect()
        };
        assert_eq!(offered("admin").len(), TOOLS.len());
        assert!(offered("write").contains(&"exec"));
        assert!(!offered("write").contains(&"s3_credentials"));
        assert!(!offered("read").contains(&"exec"));
        let shop = offered("write project:shop");
        assert!(shop.contains(&"apply") && shop.contains(&"info"));
        assert!(!shop.contains(&"registry_gc"));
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
    fn negotiates_the_protocol_version() {
        let s = server(false);
        let init = |v: &str| {
            call(
                &s,
                &json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                        "params": {"protocolVersion": v, "capabilities": {},
                                   "clientInfo": {"name": "t", "version": "0"}}}),
            )
            .unwrap()["result"]["protocolVersion"]
                .clone()
        };
        assert_eq!(init("2024-11-05"), "2024-11-05");
        assert_eq!(init("1999-01-01"), PROTOCOL_VERSIONS[0]);
    }

    #[test]
    fn notifications_get_no_reply() {
        let s = server(false);
        assert!(
            call(
                &s,
                &json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
            )
            .is_none()
        );
    }

    #[test]
    fn tail_keeps_the_end() {
        let mut t = Tail::new(4);
        for chunk in [&b"abc"[..], b"defg", b"hij"] {
            t.push(chunk);
        }
        assert_eq!(t.text(), "[6 earlier bytes omitted]\nghij");
    }
}
