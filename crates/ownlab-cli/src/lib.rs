//! The `ownlab` command-line interface.
//!
//! This crate only parses arguments and talks to the daemon through
//! [`ownlab_client`]. It never touches VMs, networks, or storage directly.
//!
//! `ownlab daemon` is parsed here as well, but the binary crate dispatches it to
//! `ownlab-daemon`, which keeps this crate free of daemon dependencies.

mod commands;
mod db;
mod engine;
mod mcp;
mod observe;
mod parse;
mod registry;
mod term;
mod trash;

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Parser;
use http_body_util::BodyExt;
use ownlab_api::Manifest;
use ownlab_api::api::{
    ApplyRequest, ApplyResponse, BucketView, DaemonInfo, ExecParams, JobRun, NetworkView,
    S3Credentials, SecretValue, SecretView, TrashedView, VolumeView, WorkloadPatch, WorkloadView,
};
use ownlab_api::name::Name;
use ownlab_api::resource::{
    Access, AllowRule, BucketGrant, BucketSpec, NetworkPolicy, NetworkSpec, RestartPolicy,
    VolumeSpec, WorkloadKind, WorkloadSpec,
};
use ownlab_api::status::{ChangeAction, InstanceState, InstanceStatus};
use ownlab_client::{Client, QUERY, utf8_percent_encode};
use serde::Serialize;

use commands::{
    BucketCommand, EgressCommand, InstanceArgs, JobCommand, NetworkCommand, ProjectCommand, RmArgs,
    RunArgs, SecretCommand, TailnetCommand, VmCommand, VolumeCommand, WebCommand, WorkloadCommand,
};
pub use commands::{Command, DaemonArgs};

const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (commit ",
    env!("GIT_COMMIT"),
    ", built ",
    env!("BUILD_DATE"),
    ")"
);

/// ownlab: a cloud in a box. Containers, VMs, and buckets on cloud-hypervisor.
#[derive(Debug, Parser)]
#[command(
    name = "ownlab",
    version,
    long_version = LONG_VERSION,
    about,
    propagate_version = true
)]
pub struct Cli {
    /// Path to the daemon's API socket.
    #[arg(long, global = true, env = "OWNLAB_SOCKET")]
    pub socket: Option<PathBuf>,

    /// Project to operate on.
    #[arg(
        long,
        short = 'p',
        global = true,
        env = "OWNLAB_PROJECT",
        default_value = "default"
    )]
    pub project: String,

    /// Output format.
    #[arg(long, short = 'o', global = true, value_enum, default_value_t = Output::Table)]
    pub output: Output,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Output {
    Table,
    Json,
}

/// Default API socket: `ownlab.sock` in the daemon's runtime directory.
pub fn default_socket() -> PathBuf {
    ownlab_client::default_runtime_dir().join("ownlab.sock")
}

/// Run a client command and return the process exit code.
/// `Command::Daemon` must be handled by the caller.
pub fn run(cli: Cli) -> Result<u8> {
    // These replace this process; they need no runtime.
    let engine = match &cli.command {
        Command::Docker(a) => Some((engine::Engine::Docker, a)),
        Command::Podman(a) => Some((engine::Engine::Podman, a)),
        _ => None,
    };
    let rt = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    };
    if let Some((e, a)) = engine {
        let err = match engine::exec(e, &cli.project, a) {
            Ok(code) => return Ok(code),
            Err(err) => err,
        };
        let Some(missing) = err.downcast_ref::<engine::MissingSocket>() else {
            return Err(err);
        };
        let socket = cli.socket.clone().unwrap_or_else(default_socket);
        let why = rt()?.block_on(explain_missing_socket(&socket, &cli.project, missing));
        bail!("{missing}\n{why}");
    }
    let rt = rt()?;
    let result = rt.block_on(dispatch(cli));
    // Don't wait for a blocked stdin reader.
    rt.shutdown_background();
    result
}

/// Why an engine socket is missing, and what to do, according to the
/// daemon.
async fn explain_missing_socket(
    api_socket: &std::path::Path,
    project: &str,
    m: &engine::MissingSocket,
) -> String {
    let engine = m.engine.name();
    let client = Client::new(api_socket.to_owned());
    let path = format!("/v1/projects/{project}/workloads/{}", m.workload);
    let w: WorkloadView = match client.get(&path).await {
        Ok(w) => w,
        Err(e) if e.to_string().contains("not found") => {
            return format!(
                "There is no workload `{}` in project `{project}`; pick one with \
                 `ownlab {engine} -w <workload>` (see `ownlab ls`).",
                m.workload
            );
        }
        Err(e) => return format!("(could not ask the daemon why: {e:#})"),
    };
    if !w.spec.sockets.iter().any(|s| s.name == m.socket_name) {
        let names: Vec<&str> = w.spec.sockets.iter().map(|s| s.name.as_str()).collect();
        return if names.is_empty() {
            format!(
                "`{}` exposes no sockets; run it with \
                 `--expose-socket {engine}=/path/to/{engine}.sock`.",
                m.workload
            )
        } else {
            format!(
                "`{}` exposes {}; pass `--socket-name {}`.",
                m.workload,
                names
                    .iter()
                    .map(|n| format!("`{n}`"))
                    .collect::<Vec<_>>()
                    .join(", "),
                names[0]
            )
        };
    }
    match w.instances.iter().find(|i| is_live(i.state)) {
        None => format!(
            "`{}` is not running; start it with `ownlab start {}`.",
            m.workload, m.workload
        ),
        Some(i) if i.state == InstanceState::Running => format!(
            "`{}` is running, but its engine doesn't answer; if it just started, wait \
             a moment, or check `ownlab logs {}`.",
            m.workload, m.workload
        ),
        Some(i) => format!(
            "`{}` is {}; try again once it is running (`ownlab ls`).",
            m.workload,
            state_str(i)
        ),
    }
}

struct Ctx {
    client: Client,
    project: Name,
    output: Output,
}

impl Ctx {
    fn p(&self, rest: &str) -> String {
        format!("/v1/projects/{}{rest}", self.project)
    }

    fn json<T: Serialize>(&self, v: &T) -> Result<bool> {
        if self.output == Output::Json {
            println!("{}", serde_json::to_string_pretty(v)?);
            return Ok(true);
        }
        Ok(false)
    }
}

fn name(s: &str) -> Result<Name> {
    Ok(s.parse()?)
}

fn q(s: &str) -> String {
    utf8_percent_encode(s, QUERY).to_string()
}

async fn dispatch(cli: Cli) -> Result<u8> {
    let socket = cli.socket.clone().unwrap_or_else(default_socket);
    let ctx = Ctx {
        client: Client::new(socket),
        project: name(&cli.project)?,
        output: cli.output,
    };

    match cli.command {
        Command::Daemon(_) => unreachable!("`ownlab daemon` is dispatched by the binary"),
        Command::Docker(_) | Command::Podman(_) => unreachable!("handled in `run`"),
        Command::Info => {
            let info: DaemonInfo = ctx.client.get("/v1/info").await?;
            if !ctx.json(&info)? {
                println!("version:     {}", info.version);
                println!("data dir:    {}", info.data_dir);
                println!("issuer:      {}", info.issuer);
                println!(
                    "s3 endpoint: {}",
                    info.s3_endpoint.unwrap_or_else(|| "-".into())
                );
            }
        }
        Command::Top {
            all,
            once,
            interval,
        } => {
            observe::top(
                &ctx,
                all,
                once,
                std::time::Duration::from_secs_f64(interval.max(0.2)),
            )
            .await?;
        }
        Command::Events {
            all,
            no_follow,
            tail,
        } => observe::events(&ctx, all, !no_follow, tail).await?,
        Command::Tailscale => observe::tailscale(&ctx).await?,
        Command::Run(args) => return run_container(&ctx, args).await,
        Command::Ls => ls(&ctx).await?,
        Command::Logs(a) => logs(&ctx, &a.name, a.follow, a.previous).await?,
        Command::Exec(a) => return exec(&ctx, &a.name, a.command).await,
        Command::Console(a) => console(&ctx, &a.name).await?,
        Command::Socket { workload, name: n } => {
            let (workload, n) = (name(&workload)?, name(&n)?);
            let w: WorkloadView = ctx
                .client
                .get(&ctx.p(&format!("/workloads/{workload}")))
                .await?;
            if !w.spec.sockets.iter().any(|s| s.name == n) {
                let names: Vec<String> = w
                    .spec
                    .sockets
                    .iter()
                    .map(|s| format!("`{}`", s.name))
                    .collect();
                if names.is_empty() {
                    bail!("`{workload}` exposes no sockets (see `--expose-socket`)");
                }
                bail!(
                    "`{workload}` has no socket `{n}`; it exposes {}",
                    names.join(", ")
                );
            }
            let path = ownlab_client::forwarded_socket(
                ctx.project.as_str(),
                workload.as_str(),
                n.as_str(),
            );
            println!("{}", path.display());
        }
        Command::Start(a) => start(&ctx, &a.name).await?,
        Command::Stop(a) => stop(&ctx, &a.name).await?,
        Command::Rm(a) => return rm_all(&ctx, a).await,
        Command::Vm(VmCommand::Create {
            name: n,
            image,
            disk,
            ssh_keys,
            instance,
        }) => {
            let image = vm_image(&image)?;
            let mut spec = base_spec(&n, WorkloadKind::Vm, &image, &instance)?;
            spec.disk = disk;
            for path in ssh_keys {
                let key = std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                spec.ssh_keys.extend(
                    key.lines()
                        .filter(|l| !l.trim().is_empty())
                        .map(str::to_owned),
                );
            }
            let w: WorkloadView = ctx.client.post(&ctx.p("/workloads"), &spec).await?;
            println!(
                "created vm {} (attach with `ownlab console {}`)",
                w.spec.name, w.spec.name
            );
        }
        Command::Workload(cmd) => return workload(&ctx, cmd).await,
        Command::Egress(cmd) => egress(&ctx, cmd).await?,
        Command::Tailnet(cmd) => tailnet(&ctx, cmd).await?,
        Command::Web(cmd) => web(&ctx, cmd).await?,
        Command::Project(cmd) => project(&ctx, cmd).await?,
        Command::Network(cmd) => network(&ctx, cmd).await?,
        Command::Volume(cmd) => volume(&ctx, cmd).await?,
        Command::Bucket(cmd) => bucket(&ctx, cmd).await?,
        Command::Secret(cmd) => secret(&ctx, cmd).await?,
        Command::Job(cmd) => job(&ctx, cmd).await?,
        Command::Db(cmd) => return db::run(&ctx, cmd).await,
        Command::Registry(cmd) => registry::run(&ctx, cmd).await?,
        Command::Diff { file, prune } => {
            let resp = apply(&ctx, &file, prune, true).await?;
            if !ctx.json(&resp)? {
                print_plan(&resp);
                if !prune {
                    prune_note(&ctx, &file).await;
                }
            }
            // Like diff(1): exit 1 when there are changes.
            return Ok(u8::from(!resp.changes.is_empty()));
        }
        Command::Apply { file, prune, yes } => {
            let plan = apply(&ctx, &file, prune, true).await?;
            if plan.changes.is_empty() {
                println!("no changes");
                if !prune {
                    prune_note(&ctx, &file).await;
                }
                return Ok(0);
            }
            print_plan(&plan);
            if !prune {
                prune_note(&ctx, &file).await;
            }
            if !yes {
                if !std::io::stdin().is_terminal() {
                    bail!("refusing to apply without confirmation; pass --yes");
                }
                eprint!("apply these changes? [y/N] ");
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if !answer.trim().eq_ignore_ascii_case("y") {
                    bail!("aborted");
                }
            }
            let resp = apply(&ctx, &file, prune, false).await?;
            println!("applied {} change(s)", resp.changes.len());
        }
        Command::Mcp(a) => mcp::serve(ctx, a.read_only).await?,
        Command::Export => {
            let m: Manifest = ctx.client.get(&ctx.p("/export")).await?;
            if !ctx.json(&m)? {
                print!("{}", m.to_toml()?);
            }
        }
    }
    Ok(0)
}

async fn patch(ctx: &Ctx, path: &str, p: &WorkloadPatch) -> Result<WorkloadView> {
    ctx.client.patch(path, p).await
}

fn is_live(s: InstanceState) -> bool {
    !matches!(s, InstanceState::Exited | InstanceState::Failed)
}

// ---------------------------------------------------------------------------
// Workloads
// ---------------------------------------------------------------------------

fn base_spec(n: &str, kind: WorkloadKind, image: &str, a: &InstanceArgs) -> Result<WorkloadSpec> {
    let mut spec: WorkloadSpec = serde_json::from_value(serde_json::json!({
        "name": n,
        "kind": kind,
        "image": image,
    }))?;
    spec.cpus = a.cpus;
    spec.memory = a.memory;
    spec.user_data = a.user_data.as_deref().map(read_user_data).transpose()?;
    spec.networks = a.networks.iter().map(|n| name(n)).collect::<Result<_>>()?;
    spec.ports = a
        .ports
        .iter()
        .map(|p| parse::port_mapping(p))
        .collect::<Result<_>>()?;
    spec.egress = a
        .egress
        .iter()
        .map(|e| e.parse().map_err(anyhow::Error::msg))
        .collect::<Result<_>>()?;
    spec.tailnet = a
        .tailnet
        .iter()
        .map(|p| p.parse().map_err(anyhow::Error::msg))
        .collect::<Result<_>>()?;
    spec.mounts = a
        .volumes
        .iter()
        .map(|v| parse::mount(v))
        .collect::<Result<_>>()?;
    Ok(spec)
}

fn read_user_data(path: &std::path::Path) -> Result<String> {
    if path == std::path::Path::new("-") {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .context("reading user data from stdin")?;
        return Ok(s);
    }
    std::fs::read_to_string(path)
        .with_context(|| format!("reading user data from {}", path.display()))
}

/// A VM image as the daemon wants it: a URL as given, or a local file as an
/// absolute path.
fn vm_image(image: &str) -> Result<String> {
    if image.starts_with("http://") || image.starts_with("https://") {
        return Ok(image.to_owned());
    }
    std::fs::canonicalize(image)
        .ok()
        .filter(|p| p.is_file())
        .map(|p| p.display().to_string())
        .with_context(|| {
            format!(
                "--image `{image}` is neither an http(s) URL nor an existing file; a VM boots a \
                 cloud disk image (raw or qcow2), not a container image"
            )
        })
}

/// `ownlab run`: create a container workload, and unless detached, follow
/// its output and exit with its exit code.
async fn run_container(ctx: &Ctx, args: RunArgs) -> Result<u8> {
    let n = match &args.name {
        Some(n) => n.clone(),
        None => parse::generated_name(&args.image),
    };
    let mut spec = base_spec(&n, WorkloadKind::Container, &args.image, &args.instance)?;
    for e in &args.env {
        let (k, v) = parse::env(e)?;
        if let ownlab_api::resource::EnvValue::Secret { secret } = &v {
            spec.secrets.retain(|s| s != secret);
        }
        spec.env.insert(k, v);
    }
    if !args.command.is_empty() {
        spec.command = Some(args.command.clone());
    }
    let attached = !args.detach && args.schedule.is_none();
    spec.restart = match &args.restart {
        Some(r) => serde_json::from_value(serde_json::Value::String(r.clone()))
            .context("--restart must be never, on-failure, or always")?,
        // An attached run is a one-off.
        None if attached => RestartPolicy::Never,
        None => RestartPolicy::OnFailure,
    };
    spec.schedule.clone_from(&args.schedule);
    spec.nested_containers = args.nested_containers;
    spec.sockets = args
        .sockets
        .iter()
        .map(|s| {
            let (n, path) = s
                .split_once('=')
                .context("--expose-socket takes NAME=/guest/path")?;
            Ok(ownlab_api::resource::SocketSpec {
                name: name(n).with_context(|| format!("--expose-socket {s}"))?,
                path: path.to_owned(),
            })
        })
        .collect::<Result<_>>()?;

    let w: WorkloadView = ctx.client.post(&ctx.p("/workloads"), &spec).await?;
    if !attached {
        println!("{}", w.spec.name);
        return Ok(0);
    }

    let path = ctx.p(&format!("/workloads/{}", w.spec.name));
    tokio::select! {
        r = logs(ctx, w.spec.name.as_str(), true, false) => r?,
        _ = tokio::signal::ctrl_c() => {
            if args.rm {
                // Nothing would remove it once it exits: remove it now
                // (its instance is stopped gracefully).
                ctx.client.delete(&path).await?;
                eprintln!("\nremoved `{}`", w.spec.name);
            } else {
                eprintln!("\ndetached; `{}` keeps running (stop it with `ownlab stop {}`)", w.spec.name, w.spec.name);
            }
            return Ok(130);
        }
    }
    let view: WorkloadView = ctx.client.get(&path).await?;
    let inst = view.instances.first();
    let code = inst.and_then(|i| i.exit_code);
    // A failed instance has already said why in its output.
    if code.is_none() && inst.is_none_or(|i| i.state != InstanceState::Failed) {
        eprintln!("ownlab: {} did not report an exit code", w.spec.name);
    }
    if args.rm {
        ctx.client.delete(&path).await?;
    }
    Ok(code.map_or(1, |c| u8::try_from(c.clamp(0, 255)).unwrap_or(1)))
}

fn human_secs(secs: i64) -> String {
    match secs.max(0) {
        s if s < 120 => format!("{s}s"),
        s if s < 7200 => format!("{}m", s / 60),
        s if s < 172_800 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86400),
    }
}

fn age(t: Option<time::OffsetDateTime>) -> String {
    t.map_or_else(
        || "-".into(),
        |t| human_secs((time::OffsetDateTime::now_utc() - t).whole_seconds()),
    )
}

fn kebab<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn state_str(i: &InstanceStatus) -> String {
    let s = kebab(&i.state);
    match i.exit_code {
        Some(c) if !is_live(i.state) => format!("{s} ({c})"),
        _ => s,
    }
}

async fn ls(ctx: &Ctx) -> Result<()> {
    let ws: Vec<WorkloadView> = ctx.client.get(&ctx.p("/workloads")).await?;
    if ctx.json(&ws)? {
        return Ok(());
    }
    let mut rows = vec![
        [
            "WORKLOAD",
            "KIND",
            "INSTANCE",
            "STATE",
            "ADDRESSES",
            "AGE",
            "RESTARTS",
            "IMAGE",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for w in &ws {
        let kind = if w.spec.is_job() {
            "job".to_owned()
        } else {
            w.spec.kind.to_string()
        };
        let image = w.spec.image.clone();
        let next = w.next_run.map(|t| {
            format!(
                "next run in {}",
                human_secs((t - time::OffsetDateTime::now_utc()).whole_seconds())
            )
        });
        if w.instances.is_empty() {
            let state = if w.stopped {
                "stopped".to_owned()
            } else if w.completed {
                "completed".to_owned()
            } else {
                next.clone().unwrap_or_else(|| "pending".into())
            };
            rows.push(vec![
                w.spec.name.to_string(),
                kind,
                "-".into(),
                state,
                "-".into(),
                "-".into(),
                "-".into(),
                image,
            ]);
            continue;
        }
        for i in &w.instances {
            let addrs = i
                .addresses
                .iter()
                .map(|a| format!("{}={}", a.network, a.ip))
                .collect::<Vec<_>>()
                .join(",");
            rows.push(vec![
                w.spec.name.to_string(),
                kind.clone(),
                i.name.clone(),
                state_str(i),
                if addrs.is_empty() { "-".into() } else { addrs },
                age(i.started_at),
                i.restarts.to_string(),
                image.clone(),
            ]);
        }
    }
    table(&rows);
    for w in &ws {
        for warning in &w.warnings {
            eprintln!("warning: {}: {warning}", w.spec.name);
        }
    }
    Ok(())
}

/// `ownlab workload ...`: the same verbs as the top level, and the old
/// spellings of `egress` and `tailnet`.
async fn workload(ctx: &Ctx, cmd: WorkloadCommand) -> Result<u8> {
    match cmd {
        WorkloadCommand::Ls => ls(ctx).await?,
        WorkloadCommand::Logs(a) => logs(ctx, &a.name, a.follow, a.previous).await?,
        WorkloadCommand::Exec(a) => return exec(ctx, &a.name, a.command).await,
        WorkloadCommand::Console(a) => console(ctx, &a.name).await?,
        WorkloadCommand::Start(a) => start(ctx, &a.name).await?,
        WorkloadCommand::Stop(a) => stop(ctx, &a.name).await?,
        WorkloadCommand::Rm(a) => return rm_all(ctx, a).await,
        WorkloadCommand::Egress { name, allow, deny } => {
            egress_change(ctx, &name, allow, deny).await?;
        }
        WorkloadCommand::Tailnet { name, allow, deny } => {
            tailnet_change(ctx, &name, allow, deny).await?;
        }
    }
    Ok(0)
}

async fn start(ctx: &Ctx, n: &str) -> Result<()> {
    ctx.client
        .post_no_content(&ctx.p(&format!("/workloads/{}/start", name(n)?)))
        .await?;
    println!("started {n}");
    Ok(())
}

async fn stop(ctx: &Ctx, n: &str) -> Result<()> {
    ctx.client
        .post_no_content(&ctx.p(&format!("/workloads/{}/stop", name(n)?)))
        .await?;
    println!("stopping {n}");
    Ok(())
}

/// Delete each workload, reporting failures and carrying on.
async fn rm_all(ctx: &Ctx, args: RmArgs) -> Result<u8> {
    let mut failed = false;
    for n in &args.names {
        if let Err(e) = rm(ctx, n, args.force).await {
            eprintln!("error: {e:#}");
            failed = true;
        }
    }
    Ok(u8::from(failed))
}

async fn egress(ctx: &Ctx, cmd: EgressCommand) -> Result<()> {
    match cmd {
        EgressCommand::Allow {
            workload,
            destinations,
        } => egress_change(ctx, &workload, destinations, Vec::new()).await,
        EgressCommand::Deny {
            workload,
            destinations,
        } => egress_change(ctx, &workload, Vec::new(), destinations).await,
        EgressCommand::Ls { workload } => {
            let ws = workloads(ctx, workload.as_deref()).await?;
            if ctx.json(
                &ws.iter()
                    .map(|w| (&w.spec.name, &w.spec.egress))
                    .collect::<BTreeMap<_, _>>(),
            )? {
                return Ok(());
            }
            let mut rows = vec![["WORKLOAD", "DESTINATION"].map(String::from).to_vec()];
            for w in &ws {
                rows.extend(
                    w.spec
                        .egress
                        .iter()
                        .map(|r| vec![w.spec.name.to_string(), r.to_string()]),
                );
            }
            table(&rows);
            Ok(())
        }
    }
}

async fn egress_change(ctx: &Ctx, n: &str, allow: Vec<String>, deny: Vec<String>) -> Result<()> {
    let path = ctx.p(&format!("/workloads/{}", name(n)?));
    for a in allow {
        let rule = a.parse().map_err(anyhow::Error::msg)?;
        patch(ctx, &path, &WorkloadPatch::AddEgress { rule }).await?;
        println!("{n}: allowed egress to {a}");
    }
    for d in deny {
        let rule = d.parse().map_err(anyhow::Error::msg)?;
        patch(ctx, &path, &WorkloadPatch::RemoveEgress { rule }).await?;
        println!("{n}: removed egress to {d}");
    }
    Ok(())
}

async fn web(ctx: &Ctx, cmd: WebCommand) -> Result<()> {
    match cmd {
        WebCommand::Reset { yes } => {
            if !yes {
                if !std::io::stdin().is_terminal() {
                    bail!("refusing to remove the passkeys without confirmation; pass --yes");
                }
                eprint!(
                    "remove every web console passkey? The next visitor to the console registers \
                     theirs. [y/N] "
                );
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if !matches!(answer.trim(), "y" | "Y" | "yes") {
                    bail!("cancelled");
                }
            }
            let r: serde_json::Value = ctx.client.delete_json("/v1/web/passkeys").await?;
            println!("removed {} passkey(s)", r["removed"]);
            Ok(())
        }
    }
}

async fn tailnet(ctx: &Ctx, cmd: TailnetCommand) -> Result<()> {
    match cmd {
        TailnetCommand::Status => observe::tailscale(ctx).await,
        TailnetCommand::Expose { workload, ports } => {
            tailnet_change(ctx, &workload, ports, Vec::new()).await
        }
        TailnetCommand::Unexpose { workload, ports } => {
            tailnet_change(ctx, &workload, Vec::new(), ports).await
        }
        TailnetCommand::Ls { workload } => {
            let ws = workloads(ctx, workload.as_deref()).await?;
            if ctx.json(
                &ws.iter()
                    .map(|w| (&w.spec.name, &w.spec.tailnet))
                    .collect::<BTreeMap<_, _>>(),
            )? {
                return Ok(());
            }
            let mut rows = vec![["WORKLOAD", "PORT"].map(String::from).to_vec()];
            for w in &ws {
                rows.extend(
                    w.spec
                        .tailnet
                        .iter()
                        .map(|p| vec![w.spec.name.to_string(), p.to_string()]),
                );
            }
            table(&rows);
            Ok(())
        }
    }
}

async fn tailnet_change(ctx: &Ctx, n: &str, expose: Vec<String>, hide: Vec<String>) -> Result<()> {
    let path = ctx.p(&format!("/workloads/{}", name(n)?));
    for a in expose {
        let port = a.parse().map_err(anyhow::Error::msg)?;
        patch(ctx, &path, &WorkloadPatch::AddTailnet { port }).await?;
        println!("{n}: exposed {a} to the tailnet");
    }
    for d in hide {
        let port = d.parse().map_err(anyhow::Error::msg)?;
        patch(ctx, &path, &WorkloadPatch::RemoveTailnet { port }).await?;
        println!("{n}: stopped exposing {d} to the tailnet");
    }
    Ok(())
}

/// One workload, or all of them, in name order.
async fn workloads(ctx: &Ctx, only: Option<&str>) -> Result<Vec<WorkloadView>> {
    let mut ws: Vec<WorkloadView> = match only {
        Some(n) => vec![
            ctx.client
                .get(&ctx.p(&format!("/workloads/{}", name(n)?)))
                .await?,
        ],
        None => ctx.client.get(&ctx.p("/workloads")).await?,
    };
    ws.sort_by(|a, b| a.spec.name.cmp(&b.spec.name));
    Ok(ws)
}

async fn rm(ctx: &Ctx, n: &str, force: bool) -> Result<()> {
    let path = ctx.p(&format!("/workloads/{}", name(n)?));
    if !force {
        let w: WorkloadView = ctx.client.get(&path).await?;
        if w.instances.iter().any(|i| is_live(i.state)) {
            bail!("`{n}` is running; stop it first or use --force");
        }
    }
    ctx.client.delete(&path).await?;
    println!("deleted {n}");
    Ok(())
}

fn table(rows: &[Vec<String>]) {
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..cols)
        .map(|c| {
            rows.iter()
                .map(|r| r.get(c).map_or(0, |s| s.chars().count()))
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = std::io::stdout().lock();
    for r in rows {
        let line: Vec<String> = r
            .iter()
            .enumerate()
            .map(|(i, s)| format!("{s:<w$}", w = widths[i]))
            .collect();
        let _ = writeln!(out, "{}", line.join("  ").trim_end());
    }
}

/// A workload, or one of its instances: `api` or `api-7f3k2`.
async fn workload_or_instance(ctx: &Ctx, n: &str) -> Result<(Name, Option<String>)> {
    let Err(err) = ctx
        .client
        .get::<WorkloadView>(&ctx.p(&format!("/workloads/{}", name(n)?)))
        .await
    else {
        return Ok((name(n)?, None));
    };
    if let Some((w, _)) = n.rsplit_once('-')
        && let Ok(w) = w.parse::<Name>()
        && let Ok(view) = ctx
            .client
            .get::<WorkloadView>(&ctx.p(&format!("/workloads/{w}")))
            .await
        && view.instances.iter().any(|i| i.name == n)
    {
        return Ok((w, Some(n.to_owned())));
    }
    Err(err)
}

async fn logs(ctx: &Ctx, n: &str, follow: bool, previous: bool) -> Result<()> {
    let (workload, instance) = workload_or_instance(ctx, n).await?;
    if previous && instance.is_some() {
        bail!("--previous takes a workload, not an instance");
    }
    let instance = instance.map_or(String::new(), |i| format!("&instance={}", q(&i)));
    let path = ctx.p(&format!(
        "/workloads/{workload}/logs?follow={follow}&previous={previous}{instance}"
    ));
    let mut body = ctx.client.stream(&path).await?;
    let mut out = std::io::stdout();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            out.write_all(&data)?;
            out.flush()?;
        }
    }
    Ok(())
}

async fn exec(ctx: &Ctx, n: &str, command: Vec<String>) -> Result<u8> {
    let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let (workload, instance) = workload_or_instance(ctx, n).await?;
    let params = ExecParams {
        argv: serde_json::to_string(&command)?,
        tty,
        instance,
    };
    let path = ctx.p(&format!(
        "/workloads/{workload}/exec?argv={}&tty={}{}",
        q(&params.argv),
        params.tty,
        params
            .instance
            .as_ref()
            .map_or(String::new(), |i| format!("&instance={}", q(i)))
    ));
    let io = ctx.client.upgrade(&path, "ownlab-exec").await?;
    term::exec_session(io, tty).await
}

async fn console(ctx: &Ctx, n: &str) -> Result<()> {
    let path = ctx.p(&format!("/workloads/{}/console", name(n)?));
    let io = ctx.client.upgrade(&path, "ownlab-console").await?;
    eprintln!("connected to {n}'s console; press Ctrl-] to detach");
    term::console_session(io).await
}

// ---------------------------------------------------------------------------
// Networks, volumes, buckets, secrets, jobs
// ---------------------------------------------------------------------------

async fn project(ctx: &Ctx, cmd: ProjectCommand) -> Result<()> {
    match cmd {
        ProjectCommand::Ls => {
            let ps: Vec<Name> = ctx.client.get("/v1/projects").await?;
            if ctx.json(&ps)? {
                return Ok(());
            }
            for p in ps {
                println!("{p}");
            }
        }
        ProjectCommand::Rm { name: n } => {
            ctx.client
                .delete(&format!("/v1/projects/{}", name(&n)?))
                .await?;
            println!("deleted project {n}");
        }
    }
    Ok(())
}

async fn network(ctx: &Ctx, cmd: NetworkCommand) -> Result<()> {
    match cmd {
        NetworkCommand::Create {
            name: n,
            subnet,
            open,
        } => {
            let spec = NetworkSpec {
                name: name(&n)?,
                subnet: subnet.map(|s| s.parse()).transpose().context("--subnet")?,
                policy: if open {
                    NetworkPolicy::Open
                } else {
                    NetworkPolicy::Isolated
                },
            };
            let v: NetworkView = ctx.client.post(&ctx.p("/networks"), &spec).await?;
            println!("created network {} ({})", v.spec.name, v.subnet);
        }
        NetworkCommand::Ls => {
            let ns: Vec<NetworkView> = ctx.client.get(&ctx.p("/networks")).await?;
            if ctx.json(&ns)? {
                return Ok(());
            }
            let mut rows = vec![["NETWORK", "SUBNET", "POLICY"].map(String::from).to_vec()];
            for n in ns {
                rows.push(vec![
                    n.spec.name.to_string(),
                    n.subnet.to_string(),
                    kebab(&n.spec.policy),
                ]);
            }
            table(&rows);
        }
        NetworkCommand::Rm { name: n } => {
            ctx.client
                .delete(&ctx.p(&format!("/networks/{}", name(&n)?)))
                .await?;
            println!("deleted network {n}");
        }
        NetworkCommand::Allow { network, from, to } => {
            network_rule(ctx, true, &network, &from, &to).await?;
        }
        NetworkCommand::Deny { network, from, to } => {
            network_rule(ctx, false, &network, &from, &to).await?;
        }
    }
    Ok(())
}

async fn network_rule(ctx: &Ctx, add: bool, network: &str, from: &str, target: &str) -> Result<()> {
    let (to, port) = target
        .split_once(':')
        .with_context(|| format!("`{target}` should be WORKLOAD:PORT[/tcp|udp]"))?;
    let path = ctx.p(&format!("/workloads/{}", name(from)?));
    let network = name(network)?;
    for w in [from, to] {
        let v: WorkloadView = ctx
            .client
            .get(&ctx.p(&format!("/workloads/{}", name(w)?)))
            .await?;
        if !v.spec.networks.contains(&network) {
            bail!("`{w}` is not on network `{network}`");
        }
    }
    let rule = AllowRule {
        to: name(to)?,
        port: port.parse().map_err(anyhow::Error::msg)?,
    };
    if add {
        patch(ctx, &path, &WorkloadPatch::AddAllow { rule }).await?;
        println!("{from} may now reach {to} on {port}");
    } else {
        patch(ctx, &path, &WorkloadPatch::RemoveAllow { rule }).await?;
        println!("{from} may no longer reach {to} on {port}");
    }
    Ok(())
}

async fn volume(ctx: &Ctx, cmd: VolumeCommand) -> Result<()> {
    match cmd {
        VolumeCommand::Create { name: n, size } => {
            ctx.client
                .post_unit(
                    &ctx.p("/volumes"),
                    &VolumeSpec {
                        name: name(&n)?,
                        size,
                    },
                )
                .await?;
            println!("created volume {n} ({size})");
        }
        VolumeCommand::Ls { deleted: true } => trash::list(ctx, "volume").await?,
        VolumeCommand::Ls { deleted: false } => {
            let vs: Vec<VolumeView> = ctx.client.get(&ctx.p("/volumes")).await?;
            if ctx.json(&vs)? {
                return Ok(());
            }
            let mut rows = vec![["VOLUME", "SIZE", "ATTACHED TO"].map(String::from).to_vec()];
            for v in vs {
                rows.push(vec![
                    v.spec.name.to_string(),
                    v.spec.size.to_string(),
                    v.attached_to.unwrap_or_else(|| "-".into()),
                ]);
            }
            table(&rows);
        }
        VolumeCommand::Rm { name: n } => {
            let t: TrashedView = ctx
                .client
                .delete_json(&ctx.p(&format!("/volumes/{}", name(&n)?)))
                .await?;
            if !ctx.json(&t)? {
                trash::deleted(&t);
            }
        }
        VolumeCommand::Restore(a) => trash::restore(ctx, "volume", a).await?,
        VolumeCommand::Purge(a) => trash::purge(ctx, "volume", a).await?,
    }
    Ok(())
}

async fn bucket(ctx: &Ctx, cmd: BucketCommand) -> Result<()> {
    match cmd {
        BucketCommand::Create { name: n } => {
            ctx.client
                .post_unit(
                    &ctx.p("/buckets"),
                    &BucketSpec {
                        name: name(&n)?,
                        quota: None,
                    },
                )
                .await?;
            println!("created bucket {n}");
        }
        BucketCommand::Ls { deleted: true } => trash::list(ctx, "bucket").await?,
        BucketCommand::Ls { deleted: false } => {
            let bs: Vec<BucketView> = ctx.client.get(&ctx.p("/buckets")).await?;
            if ctx.json(&bs)? {
                return Ok(());
            }
            let mut rows = vec![
                ["BUCKET", "OBJECTS", "SIZE", "GRANTS"]
                    .map(String::from)
                    .to_vec(),
            ];
            for b in bs {
                let grants = b
                    .grants
                    .iter()
                    .map(|(w, a)| format!("{w}:{}", kebab(a)))
                    .collect::<Vec<_>>()
                    .join(",");
                rows.push(vec![
                    b.spec.name.to_string(),
                    b.objects.to_string(),
                    bytesize::ByteSize(b.bytes).to_string(),
                    if grants.is_empty() {
                        "-".into()
                    } else {
                        grants
                    },
                ]);
            }
            table(&rows);
        }
        BucketCommand::Rm { name: n } => {
            let t: TrashedView = ctx
                .client
                .delete_json(&ctx.p(&format!("/buckets/{}", name(&n)?)))
                .await?;
            if !ctx.json(&t)? {
                trash::deleted(&t);
            }
        }
        BucketCommand::Restore(a) => trash::restore(ctx, "bucket", a).await?,
        BucketCommand::Purge(a) => trash::purge(ctx, "bucket", a).await?,
        BucketCommand::Grant {
            bucket,
            workload,
            access,
        } => {
            let access: Access = serde_json::from_value(serde_json::Value::String(access))
                .context("--access must be read, write, or read-write")?;
            let grant = BucketGrant {
                bucket: name(&bucket)?,
                access,
            };
            let path = ctx.p(&format!("/workloads/{}", name(&workload)?));
            patch(ctx, &path, &WorkloadPatch::GrantBucket { grant }).await?;
            println!(
                "granted {workload} {} access to bucket {bucket}",
                kebab(&access)
            );
        }
        BucketCommand::Revoke { bucket, workload } => {
            let path = ctx.p(&format!("/workloads/{}", name(&workload)?));
            patch(
                ctx,
                &path,
                &WorkloadPatch::RevokeBucket {
                    bucket: name(&bucket)?,
                },
            )
            .await?;
            println!("revoked {workload}'s access to bucket {bucket}");
        }
        BucketCommand::Credentials => {
            let c: S3Credentials = ctx.client.get("/v1/s3/credentials").await?;
            if ctx.json(&c)? {
                return Ok(());
            }
            println!("export AWS_ACCESS_KEY_ID={}", c.access_key_id);
            println!("export AWS_SECRET_ACCESS_KEY={}", c.secret_access_key);
            println!("export AWS_REGION={}", c.region);
            println!("export AWS_ENDPOINT_URL={}", c.endpoint);
            println!("# address buckets as <project>.<bucket>, or <bucket> in the default project");
        }
    }
    Ok(())
}

async fn secret(ctx: &Ctx, cmd: SecretCommand) -> Result<()> {
    match cmd {
        SecretCommand::Set { name: n } => {
            if std::io::stdin().is_terminal() {
                eprint!("value for {n} (end with Ctrl-D): ");
            }
            let mut value = String::new();
            std::io::stdin().read_to_string(&mut value)?;
            let value = value.strip_suffix('\n').unwrap_or(&value).to_owned();
            ctx.client
                .put_unit(
                    &ctx.p(&format!("/secrets/{}", name(&n)?)),
                    &SecretValue { value },
                )
                .await?;
            println!("set secret {n}");
        }
        SecretCommand::Ls => {
            let ss: Vec<SecretView> = ctx.client.get(&ctx.p("/secrets")).await?;
            if ctx.json(&ss)? {
                return Ok(());
            }
            let mut rows = vec![["SECRET", "UPDATED"].map(String::from).to_vec()];
            for s in ss {
                rows.push(vec![
                    s.name.to_string(),
                    format!("{} ago", age(Some(s.updated_at))),
                ]);
            }
            table(&rows);
        }
        SecretCommand::Rm { name: n } => {
            ctx.client
                .delete(&ctx.p(&format!("/secrets/{}", name(&n)?)))
                .await?;
            println!("deleted secret {n}");
        }
    }
    Ok(())
}

async fn job(ctx: &Ctx, cmd: JobCommand) -> Result<()> {
    match cmd {
        JobCommand::Runs { name: n } => {
            let runs: Vec<JobRun> = ctx
                .client
                .get(&ctx.p(&format!("/workloads/{}/runs", name(&n)?)))
                .await?;
            if ctx.json(&runs)? {
                return Ok(());
            }
            let mut rows = vec![
                [
                    "STARTED", "TRIGGER", "STATUS", "EXIT", "DURATION", "INSTANCE",
                ]
                .map(String::from)
                .to_vec(),
            ];
            for r in runs.iter().rev() {
                let duration = r.finished_at.map_or_else(
                    || "-".into(),
                    |f| format!("{:.1}s", (f - r.started_at).as_seconds_f64()),
                );
                rows.push(vec![
                    format!("{} ago", age(Some(r.started_at))),
                    kebab(&r.trigger),
                    kebab(&r.status),
                    r.exit_code.map_or_else(|| "-".into(), |c| c.to_string()),
                    duration,
                    r.instance.clone().unwrap_or_else(|| "-".into()),
                ]);
            }
            table(&rows);
        }
        JobCommand::Trigger { name: n } => {
            let run: JobRun = ctx
                .client
                .post(&ctx.p(&format!("/workloads/{}/runs", name(&n)?)), &())
                .await?;
            match run.instance {
                Some(i) => println!("started run {} as {i}", run.id),
                // Nothing ran: `concurrency = "forbid"` and a run is active.
                None => bail!(
                    "run {} was {}: the previous run is still active (`concurrency = \"forbid\"`)",
                    run.id,
                    kebab(&run.status)
                ),
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Declarative
// ---------------------------------------------------------------------------

async fn apply(
    ctx: &Ctx,
    file: &std::path::Path,
    prune: bool,
    dry_run: bool,
) -> Result<ApplyResponse> {
    let src =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let manifest = Manifest::from_toml(&src)?;
    let base = file.parent().unwrap_or(std::path::Path::new("."));
    let secrets = resolve_secrets(&manifest, base)?;
    let req = ApplyRequest {
        manifest,
        secrets,
        prune,
        dry_run,
    };
    ctx.client.post("/v1/apply", &req).await
}

/// Read the values of a manifest's secrets from their sources: environment
/// variables, or files relative to `base`. Secrets without a source, or
/// whose variable is unset, keep the value the daemon has.
fn resolve_secrets(manifest: &Manifest, base: &std::path::Path) -> Result<BTreeMap<Name, String>> {
    let mut secrets = BTreeMap::new();
    for s in &manifest.secrets {
        let value = if let Some(var) = &s.from_env {
            match std::env::var(var) {
                Ok(v) => v,
                // Fine if the daemon already has a value; it says so otherwise.
                Err(_) => continue,
            }
        } else if let Some(path) = &s.from_file {
            let p = base.join(path);
            let v = std::fs::read_to_string(&p)
                .with_context(|| format!("secret `{}`: reading {}", s.name, p.display()))?;
            v.strip_suffix('\n').unwrap_or(&v).to_owned()
        } else {
            continue;
        };
        secrets.insert(s.name.clone(), value);
    }
    Ok(secrets)
}

/// Mention resources that only `--prune` would delete, so a plan without
/// it doesn't look like the project matches the manifest.
async fn prune_note(ctx: &Ctx, file: &std::path::Path) {
    let Ok(plan) = apply(ctx, file, true, true).await else {
        return;
    };
    let extra: Vec<String> = plan
        .changes
        .iter()
        .filter(|c| c.action == ChangeAction::Delete)
        .map(|c| format!("{} {}", c.kind, c.name))
        .collect();
    if !extra.is_empty() {
        eprintln!(
            "note: not in the manifest, so kept (pass --prune to delete): {}",
            extra.join(", ")
        );
    }
}

fn print_plan(resp: &ApplyResponse) {
    if resp.changes.is_empty() {
        println!("no changes");
        return;
    }
    for c in &resp.changes {
        let (sign, verb) = match c.action {
            ChangeAction::Create => ('+', "create"),
            ChangeAction::Update => ('~', "update"),
            ChangeAction::Replace => ('!', "replace"),
            ChangeAction::Delete => ('-', "delete"),
        };
        println!("{sign} {verb} {} {}", c.kind, c.name);
        for d in &c.details {
            println!("      {d}");
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_consistent() {
        super::Cli::command().debug_assert();
    }
}
