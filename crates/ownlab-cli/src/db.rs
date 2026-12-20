//! `ownlab db`: managed databases, their stats, backups, and restores.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use bytesize::ByteSize;
use clap::{Args, Subcommand};
use http_body_util::BodyExt;
use ownlab_api::api::{
    BackupStatus, BackupView, DatabaseCredentials, DatabaseStats, DatabaseView,
    RestoreBackupRequest, RestoreReport, TrashedView,
};
use ownlab_api::resource::{BackupPolicy, DatabaseSpec, SettingValue};

use super::{Ctx, age, name, table};

#[derive(Debug, Subcommand)]
pub enum DbCommand {
    /// Create a managed database (Postgres). Workloads the policy lets in
    /// (`--client`, or `ownlab policy allow 'app -> <name>:5432'`) connect to
    /// it at `<name>.<network>.ownlab.internal`; its URL is in the secret
    /// `<name>-url`.
    Create(CreateArgs),
    /// List databases.
    Ls,
    /// Show a database: state, where to connect, size, backups.
    Show { name: String },
    /// Print how to connect: the URL, or `--env` for `PG*` variables.
    Credentials {
        name: String,
        /// Print `PGHOST=...` lines instead of the URL.
        #[arg(long)]
        env: bool,
    },
    /// Open `psql` in the database's server (as the superuser).
    Psql {
        name: String,
        /// Arguments for psql, e.g. `-- -c 'select 1'`.
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Stats: activity, sizes, cache hits, the largest tables, the costliest
    /// queries.
    Stats { name: String },
    /// Delete a database. Its data is kept in the trash (as a volume), and
    /// its backups are kept.
    Rm {
        name: String,
        /// Don't ask for confirmation.
        #[arg(long, short)]
        yes: bool,
    },
    /// Take, list, download, and delete backups.
    #[command(subcommand)]
    Backup(BackupCommand),
    /// Replace a database's data with a backup's (of any database of the
    /// project). The current data is backed up first, and its volume is
    /// kept in the trash.
    Restore {
        /// The database to restore into.
        name: String,
        /// The backup's ID (`ownlab db backup ls`).
        backup: String,
        /// Don't back up the current data first.
        #[arg(long)]
        no_backup: bool,
        /// Don't ask for confirmation.
        #[arg(long, short)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum BackupCommand {
    /// Back up a database now, while it runs.
    Create {
        name: String,
        /// Start it and return instead of waiting for it.
        #[arg(long, short)]
        detach: bool,
    },
    /// List backups, of every database or one.
    Ls { name: Option<String> },
    /// Download a backup as a tar archive (`globals.sql`, and a `pg_dump
    /// -Fc` file per database).
    Download {
        id: String,
        /// Write it here (default: `<database>-<id>.tar`; `-` for stdout).
        #[arg(long, short)]
        file: Option<PathBuf>,
    },
    /// Delete backups.
    Rm {
        #[arg(required = true)]
        ids: Vec<String>,
    },
}

#[derive(Debug, Args)]
pub struct CreateArgs {
    pub name: String,
    /// `postgres`, or `timescaledb` (Postgres with the Timescale extension). Fixed once
    /// created.
    #[arg(long, default_value = "postgres")]
    pub engine: ownlab_api::resource::DatabaseEngine,
    /// Image to run instead of the engine's (`cgr.dev/chainguard/postgres:latest`,
    /// `docker.io/timescale/timescaledb:latest-pg18`).
    #[arg(long)]
    pub image: Option<String>,
    /// Virtual CPUs.
    #[arg(long, default_value_t = 1)]
    pub cpus: u32,
    /// Memory, e.g. `2GiB`.
    #[arg(long, default_value = "1GiB")]
    pub memory: ByteSize,
    /// Size of the data volume (fixed once created).
    #[arg(long, default_value = "10GiB")]
    pub storage: ByteSize,
    /// A workload that may connect to it (repeatable; adds a policy rule).
    #[arg(long = "client", value_name = "WORKLOAD")]
    pub clients: Vec<String>,
    /// The superuser (default: postgres).
    #[arg(long)]
    pub user: Option<String>,
    /// The database created at first start (default: the name, with `_`
    /// for `-`).
    #[arg(long)]
    pub database: Option<String>,
    /// A server setting: `-c shared_buffers=256MB` (repeatable).
    #[arg(long = "set", short = 'c', value_name = "NAME=VALUE")]
    pub settings: Vec<String>,
    /// An environment variable of the server: `KEY=value` or
    /// `KEY@secret=NAME` (repeatable).
    #[arg(long = "env", short = 'e')]
    pub env: Vec<String>,
    /// Don't load `pg_stat_statements` (the console's query stats).
    #[arg(long)]
    pub no_query_stats: bool,
    /// Make it reachable from the tailnet (adds a policy rule).
    #[arg(long)]
    pub tailnet: bool,
    /// Publish it on this host port.
    #[arg(long)]
    pub host_port: Option<u16>,
    /// Back it up on this cron schedule, e.g. `0 3 * * *`.
    #[arg(long, value_name = "CRON")]
    pub backup_schedule: Option<String>,
    /// IANA time zone of the backup schedule.
    #[arg(long, requires = "backup_schedule")]
    pub backup_timezone: Option<String>,
    /// Scheduled backups to keep.
    #[arg(long, default_value_t = 7, requires = "backup_schedule")]
    pub backup_keep: u32,
}

fn setting(s: &str) -> Result<(String, SettingValue)> {
    let (k, v) = s
        .split_once('=')
        .with_context(|| format!("--set takes NAME=VALUE, got `{s}`"))?;
    Ok((k.trim().to_owned(), SettingValue::Str(v.to_owned())))
}

fn spec(a: CreateArgs) -> Result<DatabaseSpec> {
    Ok(DatabaseSpec {
        name: name(&a.name)?,
        engine: a.engine,
        image: a.image,
        cpus: a.cpus,
        memory: a.memory,
        storage: a.storage,
        user: a.user,
        database: a.database,
        config: a
            .settings
            .iter()
            .map(|s| setting(s))
            .collect::<Result<BTreeMap<_, _>>>()?,
        env: a
            .env
            .iter()
            .map(|s| crate::parse::env(s))
            .collect::<Result<BTreeMap<_, _>>>()?,
        query_stats: !a.no_query_stats,
        host_port: a.host_port,
        backup: a.backup_schedule.map(|schedule| BackupPolicy {
            schedule,
            timezone: a.backup_timezone,
            keep: a.backup_keep,
        }),
    })
}

fn confirm(question: &str) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!("refusing without confirmation; pass --yes");
    }
    eprint!("{question} [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !answer.trim().eq_ignore_ascii_case("y") {
        bail!("aborted");
    }
    Ok(())
}

fn when(t: Option<time::OffsetDateTime>) -> String {
    t.map_or_else(|| "-".into(), |t| format!("{} ago", age(Some(t))))
}

fn until(t: Option<time::OffsetDateTime>) -> String {
    t.map_or_else(
        || "-".into(),
        |t| {
            let secs = (t - time::OffsetDateTime::now_utc()).whole_seconds();
            format!("in {}", super::human_secs(secs))
        },
    )
}

pub async fn run(ctx: &Ctx, cmd: DbCommand) -> Result<u8> {
    match cmd {
        DbCommand::Create(a) => {
            let mut rules = Vec::new();
            for c in &a.clients {
                name(c)?;
            }
            if !a.clients.is_empty() {
                let clients = if a.clients.len() == 1 {
                    a.clients[0].clone()
                } else {
                    format!("{{{}}}", a.clients.join(", "))
                };
                rules.push(format!("{clients} -> {}:{}", a.name, a.engine.port()));
            }
            if a.tailnet {
                rules.push(format!("tailnet -> {}:{}", a.name, a.engine.port()));
            }
            let s = spec(a)?;
            let v: DatabaseView = ctx.client.post(&ctx.p("/databases"), &s).await?;
            if !rules.is_empty() {
                crate::policy::add(ctx, &rules).await.with_context(|| {
                    format!(
                        "`{}` was created, but adding to the policy failed",
                        v.spec.name
                    )
                })?;
            }
            if !ctx.json(&v)? {
                println!(
                    "created database {} (starting; `ownlab db show {}`)\n  workloads connect \
                     to {}:{} with the URL in secret `{}-url`, e.g.\n    ownlab run -e \
                     DATABASE_URL@secret={}-url ...",
                    v.spec.name, v.spec.name, v.host, v.port, v.spec.name, v.spec.name
                );
            }
        }
        DbCommand::Ls => {
            let dbs: Vec<DatabaseView> = ctx.client.get(&ctx.p("/databases")).await?;
            if ctx.json(&dbs)? {
                return Ok(0);
            }
            let mut rows = vec![
                [
                    "DATABASE",
                    "STATE",
                    "VERSION",
                    "HOST",
                    "SIZE",
                    "BACKUPS",
                    "LAST BACKUP",
                ]
                .map(String::from)
                .to_vec(),
            ];
            for v in dbs {
                rows.push(vec![
                    v.spec.name.to_string(),
                    v.busy
                        .clone()
                        .map_or(v.state.clone(), |b| format!("{} ({b})", v.state)),
                    v.version.clone().unwrap_or_else(|| "-".into()),
                    format!("{}:{}", v.host, v.port),
                    ByteSize(v.volume_bytes).to_string(),
                    v.backups.to_string(),
                    when(v.last_backup),
                ]);
            }
            table(&rows);
        }
        DbCommand::Show { name: n } => {
            let v: DatabaseView = ctx
                .client
                .get(&ctx.p(&format!("/databases/{}", name(&n)?)))
                .await?;
            if ctx.json(&v)? {
                return Ok(0);
            }
            show(&v);
        }
        DbCommand::Credentials { name: n, env } => {
            let c: DatabaseCredentials = ctx
                .client
                .get(&ctx.p(&format!("/databases/{}/credentials", name(&n)?)))
                .await?;
            if ctx.json(&c)? {
                return Ok(0);
            }
            if env {
                println!("PGHOST={}", c.host);
                println!("PGPORT={}", c.port);
                println!("PGUSER={}", c.user);
                println!("PGPASSWORD={}", c.password);
                println!("PGDATABASE={}", c.database);
            } else {
                println!("{}", c.url);
            }
        }
        DbCommand::Psql { name: n, args } => {
            let v: DatabaseView = ctx
                .client
                .get(&ctx.p(&format!("/databases/{}", name(&n)?)))
                .await?;
            let mut argv = vec![
                "psql".to_owned(),
                "-U".into(),
                v.spec.user.clone().unwrap_or_else(|| "postgres".into()),
                "-d".into(),
                v.spec
                    .database
                    .clone()
                    .unwrap_or_else(|| v.spec.name.as_str().replace('-', "_")),
            ];
            argv.extend(args);
            return super::exec(ctx, &n, argv).await;
        }
        DbCommand::Stats { name: n } => {
            let s: DatabaseStats = ctx
                .client
                .get(&ctx.p(&format!("/databases/{}/stats", name(&n)?)))
                .await?;
            if !ctx.json(&s)? {
                stats(&s);
            }
        }
        DbCommand::Rm { name: n, yes } => {
            let n = name(&n)?;
            if !yes {
                confirm(&format!(
                    "delete database {n}? (its data goes to the trash, its backups are kept)"
                ))?;
            }
            let t: TrashedView = ctx
                .client
                .delete_json(&ctx.p(&format!("/databases/{n}")))
                .await?;
            if !ctx.json(&t)? {
                println!(
                    "deleted database {n}; its data is kept in the trash as volume {} \
                     (`ownlab volume ls --deleted`), its backups are kept (`ownlab db backup ls \
                     {n}`)",
                    t.id
                );
            }
        }
        DbCommand::Backup(cmd) => return backup(ctx, cmd).await,
        DbCommand::Restore {
            name: n,
            backup,
            no_backup,
            yes,
        } => {
            let n = name(&n)?;
            if !yes {
                confirm(&format!(
                    "replace the data of database {n} with backup {backup}? Clients are cut off \
                     until it is done{}",
                    if no_backup {
                        ""
                    } else {
                        " (the current data is backed up first)"
                    }
                ))?;
            }
            eprintln!("restoring {backup} into {n}...");
            let r: RestoreReport = ctx
                .client
                .post(
                    &ctx.p(&format!(
                        "/databases/{n}/restore{}",
                        if no_backup { "?skip_backup=true" } else { "" }
                    )),
                    &RestoreBackupRequest { backup },
                )
                .await?;
            if !ctx.json(&r)? {
                println!("restored database {n}");
                if let Some(b) = &r.pre_restore_backup {
                    println!("  the data it had is in backup {b}");
                }
                println!(
                    "  its old volume is in the trash as {} (`ownlab volume purge {}` frees it)",
                    r.previous_data, r.previous_data
                );
                if !r.warnings.is_empty() {
                    println!("warnings:");
                    for w in &r.warnings {
                        println!("  {w}");
                    }
                }
            }
        }
    }
    Ok(0)
}

fn show(v: &DatabaseView) {
    let s = &v.spec;
    let row = |k: &str, val: String| println!("{k:<14}{val}");
    row("database:", s.name.to_string());
    if !s.engine.is_default() {
        row("engine:", s.engine.to_string());
    }
    row(
        "state:",
        v.busy.as_ref().map_or(v.state.clone(), |b| {
            format!("{} ({b} in progress)", v.state)
        }),
    );
    row("image:", s.image().to_owned());
    if let Some(version) = &v.version {
        row("version:", version.clone());
    }
    row("connect to:", format!("{}:{}", v.host, v.port));
    row("user / db:", format!("{} / {}", s.user(), s.database()));
    if let (Some(pw), Some(url)) = (s.password_secret(), s.url_secret()) {
        row("secrets:", format!("{pw} (password), {url} (URL)"));
    }
    row(
        "resources:",
        format!("{} vCPU, {}, {} storage", s.cpus, s.memory, s.storage),
    );
    row("data:", ByteSize(v.volume_bytes).to_string());
    if !s.config.is_empty() {
        let settings: Vec<String> = s.config.iter().map(|(k, v)| format!("{k}={v}")).collect();
        row("settings:", settings.join(", "));
    }
    if let Some(p) = s.host_port {
        row("exposed:", format!("host port {p}"));
    }
    row(
        "backups:",
        format!(
            "{} ({}), last {}",
            v.backups,
            ByteSize(v.backup_bytes),
            when(v.last_backup)
        ),
    );
    match &s.backup {
        Some(b) => row(
            "schedule:",
            format!(
                "{}{} keeping {}, next {}",
                b.schedule,
                b.timezone
                    .as_deref()
                    .map_or(String::new(), |tz| format!(" ({tz})")),
                b.keep,
                until(v.next_backup)
            ),
        ),
        None => row("schedule:", "none".into()),
    }
    for w in &v.warnings {
        println!("warning: {w}");
    }
}

fn stats(s: &DatabaseStats) {
    if let Some(e) = &s.error {
        println!("note: {e}");
    }
    if let Some(v) = &s.version {
        println!(
            "Postgres {v}, up {}",
            s.started_at.map_or_else(|| "-".into(), |t| age(Some(t)))
        );
    }
    if let Some(p) = s.history.last() {
        let tps = p.commits + p.rollbacks;
        println!(
            "connections {}/{} ({} active, {} idle in transaction, {} waiting on locks)",
            p.active + p.idle + p.idle_in_transaction,
            p.max_connections,
            p.active,
            p.idle_in_transaction,
            p.waiting
        );
        println!(
            "{tps:.1} transactions/s ({:.1} rollbacks/s), {:.0} rows read/s, {:.0} rows written/s",
            p.rollbacks, p.rows_read, p.rows_written
        );
        println!(
            "cache hit {}, WAL {}/s, temp files {}/s, size {}",
            p.cache_hit
                .map_or_else(|| "-".into(), |h| format!("{:.2}%", h * 100.0)),
            rate(p.wal_bytes),
            rate(p.temp_bytes),
            ByteSize(p.size)
        );
    }
    if let Some(age) = s.xid_age {
        println!("oldest transaction ID age {age}");
    }
    if !s.databases.is_empty() {
        println!();
        let mut rows = vec![
            [
                "DATABASE",
                "SIZE",
                "CONNECTIONS",
                "COMMITS",
                "ROLLBACKS",
                "CACHE HIT",
            ]
            .map(String::from)
            .to_vec(),
        ];
        for d in &s.databases {
            rows.push(vec![
                d.name.clone(),
                ByteSize(d.size).to_string(),
                d.connections.to_string(),
                d.commits.to_string(),
                d.rollbacks.to_string(),
                d.cache_hit
                    .map_or_else(|| "-".into(), |h| format!("{:.2}%", h * 100.0)),
            ]);
        }
        table(&rows);
    }
    if !s.tables.is_empty() {
        println!();
        let mut rows = vec![
            [
                "TABLE",
                "DATABASE",
                "SIZE",
                "ROWS",
                "DEAD",
                "SEQ SCANS",
                "LAST VACUUM",
            ]
            .map(String::from)
            .to_vec(),
        ];
        for t in s.tables.iter().take(15) {
            rows.push(vec![
                t.name.clone(),
                t.database.clone(),
                ByteSize(t.size).to_string(),
                t.rows.to_string(),
                t.dead_rows.to_string(),
                t.seq_scans.to_string(),
                when(t.last_vacuum),
            ]);
        }
        table(&rows);
    }
    if !s.activity.is_empty() {
        println!();
        let mut rows = vec![
            ["PID", "DATABASE", "STATE", "FOR", "WAIT", "QUERY"]
                .map(String::from)
                .to_vec(),
        ];
        for a in &s.activity {
            rows.push(vec![
                a.pid.to_string(),
                a.database.clone().unwrap_or_default(),
                a.state.clone().unwrap_or_default(),
                a.seconds.map_or_else(|| "-".into(), |s| format!("{s:.1}s")),
                a.wait.clone().unwrap_or_default(),
                one_line(a.query.as_deref().unwrap_or_default(), 70),
            ]);
        }
        table(&rows);
    }
    if !s.statements.is_empty() {
        println!();
        let mut rows = vec![
            ["CALLS", "TOTAL", "MEAN", "ROWS", "QUERY"]
                .map(String::from)
                .to_vec(),
        ];
        for q in s.statements.iter().take(10) {
            rows.push(vec![
                q.calls.to_string(),
                format!("{:.0}ms", q.total_ms),
                format!("{:.2}ms", q.mean_ms),
                q.rows.to_string(),
                one_line(&q.query, 70),
            ]);
        }
        table(&rows);
    } else if let Some(note) = &s.statements_note {
        println!("\nquery stats: {note}");
    }
}

/// Bytes per second, for display.
fn rate(bytes: f64) -> String {
    let mut v = bytes.max(0.0);
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB"] {
        if v < 1024.0 {
            break;
        }
        v /= 1024.0;
        unit = next;
    }
    if unit == "B" {
        format!("{v:.0} B")
    } else {
        format!("{v:.1} {unit}")
    }
}

fn one_line(s: &str, max: usize) -> String {
    let flat: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        return flat;
    }
    let cut: String = flat.chars().take(max - 1).collect();
    format!("{cut}…")
}

async fn backup(ctx: &Ctx, cmd: BackupCommand) -> Result<u8> {
    match cmd {
        BackupCommand::Create { name: n, detach } => {
            let n = name(&n)?;
            if !detach {
                eprintln!("backing up {n}...");
            }
            let b: BackupView = ctx
                .client
                .post(
                    &ctx.p(&format!("/databases/{n}/backups?wait={}", !detach)),
                    &(),
                )
                .await?;
            if ctx.json(&b)? {
                return Ok(u8::from(b.status == BackupStatus::Failed));
            }
            match b.status {
                BackupStatus::Running => println!("backup {} started", b.id),
                BackupStatus::Succeeded => println!(
                    "backup {} ({}; {})",
                    b.id,
                    ByteSize(b.bytes),
                    b.databases.join(", ")
                ),
                BackupStatus::Failed => {
                    bail!(
                        "backup {} failed: {}",
                        b.id,
                        b.error.as_deref().unwrap_or("unknown error")
                    )
                }
            }
        }
        BackupCommand::Ls { name: n } => {
            let path = match &n {
                Some(n) => ctx.p(&format!("/databases/{}/backups", name(n)?)),
                None => ctx.p("/backups"),
            };
            let bs: Vec<BackupView> = ctx.client.get(&path).await?;
            if ctx.json(&bs)? {
                return Ok(0);
            }
            let mut rows = vec![
                [
                    "ID",
                    "DATABASE",
                    "STATUS",
                    "TRIGGER",
                    "TAKEN",
                    "SIZE",
                    "VERSION",
                    "DATABASES",
                ]
                .map(String::from)
                .to_vec(),
            ];
            for b in &bs {
                rows.push(vec![
                    b.id.clone(),
                    b.database.to_string(),
                    super::kebab(&b.status),
                    super::kebab(&b.trigger),
                    when(Some(b.started_at)),
                    if b.status == BackupStatus::Succeeded {
                        ByteSize(b.bytes).to_string()
                    } else {
                        "-".into()
                    },
                    b.server_version.clone().unwrap_or_else(|| "-".into()),
                    if b.status == BackupStatus::Failed {
                        b.error.clone().unwrap_or_default()
                    } else {
                        b.databases.join(", ")
                    },
                ]);
            }
            table(&rows);
        }
        BackupCommand::Download { id, file: output } => {
            let b: BackupView = ctx.client.get(&ctx.p(&format!("/backups/{id}"))).await?;
            let mut body = ctx
                .client
                .stream(&ctx.p(&format!("/backups/{id}/download")))
                .await?;
            let to_stdout = output.as_deref() == Some(std::path::Path::new("-"));
            let path = output.unwrap_or_else(|| format!("{}-{id}.tar", b.database).into());
            let mut out: Box<dyn Write> = if to_stdout {
                Box::new(std::io::stdout().lock())
            } else {
                Box::new(std::io::BufWriter::new(
                    std::fs::File::create(&path)
                        .with_context(|| format!("creating {}", path.display()))?,
                ))
            };
            let mut n = 0u64;
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame?.into_data() {
                    out.write_all(&data)?;
                    n += data.len() as u64;
                }
            }
            out.flush()?;
            if !to_stdout {
                eprintln!("wrote {} ({})", path.display(), ByteSize(n));
            }
        }
        BackupCommand::Rm { ids } => {
            let mut failed = false;
            for id in ids {
                match ctx.client.delete(&ctx.p(&format!("/backups/{id}"))).await {
                    Ok(()) => println!("deleted backup {id}"),
                    Err(e) => {
                        eprintln!("{id}: {e:#}");
                        failed = true;
                    }
                }
            }
            return Ok(u8::from(failed));
        }
    }
    Ok(0)
}
