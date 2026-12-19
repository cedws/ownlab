//! Managed databases.
//!
//! A database is a resource of its own (`[[database]]`, `ownlab db`), but it
//! runs on the same machinery as everything else: [`materialize`] gives each
//! database
//!
//! - a container workload of its name running the server (by default
//!   Chainguard's Postgres image), restarted always;
//! - a volume of its name holding the data directory;
//! - secrets `<name>-password` (generated once) and `<name>-url`, which
//!   workloads can reference like any secret.
//!
//! Those records carry `database`, so exports, `apply --prune`, and the
//! imperative commands for workloads, volumes, and secrets leave them
//! alone. Workloads of the project that share a network with a database may
//! connect to its port without allow rules ([`allow_rules`]).
//!
//! The daemon itself talks to each server over SQL, from outside the guest,
//! for stats ([`stats`]), and runs the server's own tools in the guest (as
//! `ownlab exec` does) for logical backups and restores ([`backup`]).

pub mod api;
pub mod backup;
mod exec;
pub mod stats;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Result, bail};
use ownlab_api::api::DatabaseSample;
use ownlab_api::error::ValidationError;
use ownlab_api::name::Name;
use ownlab_api::net::{PortMapping, PortSpec, Protocol};
use ownlab_api::resource::{
    DATABASE_MOUNT, DATABASE_PGDATA, DatabaseEngine, DatabaseSpec, EnvValue, Mount, RestartPolicy,
    SettingValue, VolumeSpec, WorkloadKind, WorkloadSpec,
};
use ownlab_api::status::InstanceState;
use time::OffsetDateTime;

use crate::daemon::{DEFAULT_NETWORK, Daemon};
use crate::store::{Project, SecretRecord, VolumeRecord, WorkloadRecord};

/// Session options that keep a session's statements out of
/// `pg_stat_statements` (the daemon's stats queries, dumps, and restores):
/// the query stats show the clients' work. Only superusers may set it, and
/// the daemon signs in as one.
pub const UNTRACKED: &str = "-c pg_stat_statements.track=none";

/// How often the daemon samples each running database's counters.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(10);
/// Samples kept per database (an hour).
const HISTORY: usize = 360;

/// What the daemon knows about a database besides its records.
#[derive(Debug, Default)]
pub struct DbState {
    pub history: VecDeque<DatabaseSample>,
    /// Counters of the previous sample, and the instance they came from.
    pub last: Option<(String, stats::Counters)>,
    pub version: Option<String>,
    pub started_at: Option<OffsetDateTime>,
    /// Why the last sample failed.
    pub error: Option<String>,
    /// A backup or restore in progress.
    pub busy: Option<&'static str>,
    /// Being restored: clients are cut off and the daemon stays away.
    pub maintenance: bool,
    /// The schedule key and the next scheduled backup (unix seconds).
    pub next_backup: Option<(String, i64)>,
    /// The instance whose superuser password was last checked.
    pub password_checked: Option<String>,
}

/// Per-database runtime state, by (project, database).
#[derive(Debug, Default)]
pub struct Runtime(Mutex<HashMap<(Name, Name), DbState>>);

impl Runtime {
    pub fn lock(&self) -> MutexGuard<'_, HashMap<(Name, Name), DbState>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn with<T>(&self, project: &Name, db: &Name, f: impl FnOnce(&mut DbState) -> T) -> T {
        f(self
            .lock()
            .entry((project.clone(), db.clone()))
            .or_default())
    }

    /// Databases being restored, which nobody but the daemon may reach.
    pub fn in_maintenance(&self, project: &Name, db: &Name) -> bool {
        self.lock()
            .get(&(project.clone(), db.clone()))
            .is_some_and(|s| s.maintenance)
    }
}

/// Mark a database busy with `what` (a backup or restore); fails if it
/// already is.
pub fn begin(d: &Arc<Daemon>, project: &Name, db: &Name, what: &'static str) -> Result<Busy> {
    d.dbs.with(project, db, |s| {
        if let Some(other) = s.busy {
            bail!(crate::api::ConflictError(format!(
                "database `{db}` is busy with a {other}; try again when it is done"
            )));
        }
        s.busy = Some(what);
        Ok(())
    })?;
    Ok(Busy {
        d: d.clone(),
        key: (project.clone(), db.clone()),
    })
}

/// A backup or restore in progress; clears the mark (and maintenance)
/// when dropped.
#[derive(Debug)]
pub struct Busy {
    d: Arc<Daemon>,
    key: (Name, Name),
}

impl Drop for Busy {
    fn drop(&mut self) {
        if let Some(s) = self.d.dbs.lock().get_mut(&self.key) {
            s.busy = None;
            s.maintenance = false;
        }
    }
}

/// The network clients reach a database on (its first, or the default one).
pub fn first_network(spec: &DatabaseSpec) -> Name {
    spec.networks
        .first()
        .cloned()
        .unwrap_or_else(|| DEFAULT_NETWORK.parse().expect("valid name"))
}

/// The name workloads connect to.
pub fn host(spec: &DatabaseSpec) -> String {
    format!("{}.{}.ownlab.internal", spec.name, first_network(spec))
}

/// `postgres://user:password@host:port/database`.
pub fn url(spec: &DatabaseSpec, password: &str) -> String {
    format!(
        "postgres://{}:{password}@{}:{}/{}",
        spec.user(),
        host(spec),
        spec.engine.port(),
        spec.database()
    )
}

/// A password that needs no quoting anywhere: in URLs, SQL, or shells.
fn new_password() -> Result<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let bytes = ownlab_imds::random_bytes(32)?;
    Ok(bytes
        .iter()
        .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
        .collect())
}

/// The workload that runs a database's server.
pub fn workload_spec(db: &DatabaseSpec) -> WorkloadSpec {
    let mut env: BTreeMap<String, EnvValue> = db.env.clone();
    if let Some(secret) = db.password_secret() {
        env.insert("POSTGRES_PASSWORD".into(), EnvValue::Secret { secret });
    }
    env.insert("POSTGRES_USER".into(), EnvValue::Literal(db.user().into()));
    env.insert("POSTGRES_DB".into(), EnvValue::Literal(db.database()));
    env.insert("PGDATA".into(), EnvValue::Literal(DATABASE_PGDATA.into()));
    if db.engine == DatabaseEngine::Timescaledb {
        // The image tunes postgresql.conf at first start for the memory and
        // CPUs it finds, and finds none in a microVM (its tuner panics):
        // tell it the VM's.
        env.entry("TS_TUNE_MEMORY".into()).or_insert_with(|| {
            EnvValue::Literal(format!("{}MB", (db.memory.as_u64() >> 20).max(1)))
        });
        env.entry("TS_TUNE_NUM_CPUS".into())
            .or_insert_with(|| EnvValue::Literal(db.cpus.max(1).to_string()));
        // Its tuner would also cut max_connections to 25 on a small VM;
        // keep Postgres' 100, as for the postgres engine.
        env.entry("TS_TUNE_MAX_CONNS".into())
            .or_insert_with(|| EnvValue::Literal("100".into()));
    }

    // Settings go on the command line; the image's entrypoint puts
    // `postgres` in front of arguments that start with `-`.
    let mut config = db.config.clone();
    // Preloaded libraries: the configured ones, the engine's (TimescaleDB),
    // and pg_stat_statements for the query stats.
    let key = "shared_preload_libraries".to_owned();
    let mut libs: Vec<String> = config
        .get(&key)
        .map(|v| {
            v.to_string()
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let wanted = db
        .engine
        .preload()
        .iter()
        .copied()
        .chain(db.query_stats.then_some("pg_stat_statements"));
    for lib in wanted {
        if !libs.iter().any(|l| l == lib) {
            libs.push(lib.to_owned());
        }
    }
    if !libs.is_empty() {
        config.insert(key, SettingValue::Str(libs.join(",")));
    }
    if db.engine == DatabaseEngine::Timescaledb {
        // TimescaleDB reports usage to Timescale unless told not to.
        config
            .entry("timescaledb.telemetry_level".into())
            .or_insert_with(|| SettingValue::Str("off".into()));
    }
    let command = (!config.is_empty()).then(|| {
        config
            .iter()
            .flat_map(|(k, v)| ["-c".to_owned(), format!("{k}={v}")])
            .collect()
    });

    WorkloadSpec {
        name: db.name.clone(),
        kind: WorkloadKind::Container,
        image: db.image().to_owned(),
        entrypoint: None,
        command,
        cpus: db.cpus,
        memory: db.memory,
        replicas: 1,
        restart: RestartPolicy::Always,
        env,
        secrets: Vec::new(),
        // As `Daemon::normalize` would make it, so that the spec stays the
        // same from one commit to the next (a change restarts the server).
        networks: if db.networks.is_empty() {
            vec![first_network(db)]
        } else {
            db.networks.clone()
        },
        ports: db
            .host_port
            .map(|host| PortMapping {
                host,
                guest: db.engine.port(),
                protocol: Protocol::Tcp,
                bind: None,
            })
            .into_iter()
            .collect(),
        allow: Vec::new(),
        egress: Vec::new(),
        tailnet: if db.tailnet {
            vec![PortSpec {
                port: db.engine.port(),
                protocol: Protocol::Tcp,
            }]
        } else {
            Vec::new()
        },
        service: None,
        mounts: vec![Mount {
            volume: db.name.clone(),
            path: DATABASE_MOUNT.into(),
            read_only: false,
        }],
        scratch: None,
        limits: ownlab_api::resource::Limits::default(),
        buckets: Vec::new(),
        nested_containers: false,
        sockets: Vec::new(),
        schedule: None,
        timezone: None,
        concurrency: ownlab_api::resource::ConcurrencyPolicy::default(),
        timeout: None,
        history: None,
        disk: None,
        ssh_keys: Vec::new(),
        user_data: None,
    }
}

/// Make a project's databases' workloads, volumes, and secrets match its
/// databases: create what is missing, update what changed, and remove what
/// belonged to databases that are gone (their volumes go to the trash; see
/// [`crate::trash::take_removed`]). Runs on every change of desired state
/// ([`Daemon::normalize`]).
pub fn materialize(p: &mut Project) -> Result<()> {
    let gone = |owner: &Option<Name>, dbs: &BTreeMap<Name, _>| {
        owner.as_ref().is_some_and(|d| !dbs.contains_key(d))
    };
    let dbs = p.databases.clone();
    p.workloads.retain(|_, w| !gone(&w.database, &dbs));
    p.volumes.retain(|_, v| !gone(&v.database, &dbs));
    p.secrets.retain(|_, s| !gone(&s.database, &dbs));

    for (name, rec) in &dbs {
        let db = &rec.spec;
        let mine = Some(name.clone());
        let clash = |kind: &str| {
            anyhow::anyhow!(ownlab_api::Error::Invalid(vec![ValidationError::new(
                format!("database[{name}]"),
                format!("a {kind} of the same name exists that isn't the database's"),
            )]))
        };

        // Secrets: the password is generated once and kept.
        let (Some(pw_name), Some(url_name)) = (db.password_secret(), db.url_secret()) else {
            bail!("database `{name}`: name too long");
        };
        let password = match p.secrets.get(&pw_name) {
            Some(s) if s.database == mine => s.value.clone(),
            Some(_) => return Err(clash("secret")),
            None => {
                let value = new_password()?;
                p.secrets.insert(
                    pw_name.clone(),
                    SecretRecord {
                        value: value.clone(),
                        updated_at: OffsetDateTime::now_utc(),
                        origin: rec.origin,
                        database: mine.clone(),
                    },
                );
                value
            }
        };
        let url = url(db, &password);
        match p.secrets.get_mut(&url_name) {
            Some(s) if s.database != mine => return Err(clash("secret")),
            Some(s) if s.value == url => {}
            Some(s) => {
                s.value = url;
                s.updated_at = OffsetDateTime::now_utc();
            }
            None => {
                p.secrets.insert(
                    url_name,
                    SecretRecord {
                        value: url,
                        updated_at: OffsetDateTime::now_utc(),
                        origin: rec.origin,
                        database: mine.clone(),
                    },
                );
            }
        }

        // The volume. Its size is fixed once it exists.
        match p.volumes.get(name) {
            Some(v) if v.database != mine => return Err(clash("volume")),
            Some(_) => {}
            None => {
                p.volumes.insert(
                    name.clone(),
                    VolumeRecord {
                        spec: VolumeSpec {
                            name: name.clone(),
                            size: db.storage,
                        },
                        origin: rec.origin,
                        database: mine.clone(),
                    },
                );
            }
        }

        // The server.
        let spec = workload_spec(db);
        match p.workloads.get_mut(name) {
            Some(w) if w.database != mine => return Err(clash("workload")),
            Some(w) => {
                if !w.spec.same_runtime(&spec) {
                    w.generation += 1;
                    w.completed = None;
                }
                w.spec = spec;
                w.origin = rec.origin;
            }
            None => {
                p.workloads.insert(
                    name.clone(),
                    WorkloadRecord {
                        spec,
                        stopped: false,
                        origin: rec.origin,
                        generation: 1,
                        completed: None,
                        database: mine.clone(),
                    },
                );
            }
        }
    }
    Ok(())
}

/// Changes to databases that can't be made: what initdb fixed when the
/// database was created.
pub fn change_problems(old: &Project, new: &Project) -> Vec<ValidationError> {
    let mut out = Vec::new();
    for (name, n) in &new.databases {
        let Some(o) = old.databases.get(name) else {
            continue;
        };
        let (o, n) = (&o.spec, &n.spec);
        let mut fixed = |field: &str, before: String, after: String| {
            if before != after {
                out.push(ValidationError::new(
                    format!("database[{name}].{field}"),
                    format!(
                        "is fixed when the database is created ({before} -> {after}); create a new \
                         database and restore a backup into it instead"
                    ),
                ));
            }
        };
        fixed("storage", o.storage.to_string(), n.storage.to_string());
        fixed("user", o.user().into(), n.user().into());
        fixed("database", o.database(), n.database());
        fixed("engine", o.engine.to_string(), n.engine.to_string());
    }
    out
}

/// Implicit allow rules: every live instance of the project may connect to
/// its databases' servers on the networks they share, unless the database
/// is being restored.
pub fn allow_rules(
    d: &Daemon,
    projects: &BTreeMap<Name, Project>,
    live: &[&crate::daemon::Instance],
) -> Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr, u16)> {
    let mut out = Vec::new();
    for server in live {
        let project = &server.status.project;
        let Some(db) = projects
            .get(project)
            .and_then(|p| p.databases.get(&server.status.workload))
        else {
            continue;
        };
        if d.dbs.in_maintenance(project, &db.spec.name) {
            continue;
        }
        for client in live {
            if client.status.project != *project || client.status.name == server.status.name {
                continue;
            }
            for a in &client.nets {
                if let Some(b) = server.nets.iter().find(|b| b.network == a.network) {
                    out.push((a.ip, b.ip, db.spec.engine.port()));
                }
            }
        }
    }
    out
}

/// The running instance of a database's server, with its address.
pub fn server(d: &Daemon, project: &Name, db: &Name) -> Option<(String, std::net::Ipv4Addr)> {
    let rt = d.rt();
    rt.instances
        .values()
        .find(|i| i.live() && i.belongs_to(project, db) && i.status.state == InstanceState::Running)
        .and_then(|i| Some((i.status.name.clone(), i.nets.first()?.ip)))
}

/// The superuser's password.
pub fn password(d: &Daemon, project: &Name, spec: &DatabaseSpec) -> Result<String> {
    let name = spec
        .password_secret()
        .ok_or_else(|| anyhow::anyhow!("database name too long"))?;
    d.store
        .load_project(project)?
        .secrets
        .get(&name)
        .map(|s| s.value.clone())
        .ok_or_else(|| anyhow::anyhow!("secret `{name}` is missing"))
}

/// Sample stats and take scheduled backups, forever.
pub async fn run(d: Arc<Daemon>) {
    let mut ticks = tokio::time::interval(Duration::from_secs(1));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_sample = tokio::time::Instant::now() - SAMPLE_EVERY;
    loop {
        ticks.tick().await;
        if d.shutting_down() {
            return;
        }
        let databases = match d.store.projects().and_then(|ps| {
            ps.into_iter()
                .map(|p| Ok((p.clone(), d.store.load_project(&p)?.databases)))
                .collect::<Result<Vec<_>>>()
        }) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("databases: {e:#}");
                continue;
            }
        };
        forget_gone(&d, &databases);
        backup::schedule(&d, &databases);
        if last_sample.elapsed() >= SAMPLE_EVERY {
            last_sample = tokio::time::Instant::now();
            for (project, dbs) in &databases {
                for rec in dbs.values() {
                    let d = d.clone();
                    let (project, spec) = (project.clone(), rec.spec.clone());
                    tokio::spawn(async move { stats::sample(&d, &project, &spec).await });
                }
            }
        }
    }
}

/// Drop the runtime state of databases that no longer exist.
fn forget_gone(d: &Daemon, databases: &[(Name, BTreeMap<Name, crate::store::DatabaseRecord>)]) {
    d.dbs.lock().retain(|(p, n), s| {
        s.busy.is_some()
            || databases
                .iter()
                .any(|(dp, dbs)| dp == p && dbs.contains_key(n))
    });
}

/// Describe a database for the API.
pub fn view(
    d: &Daemon,
    project: &Name,
    p: &Project,
    rec: &crate::store::DatabaseRecord,
    backups: &[ownlab_api::api::BackupView],
) -> ownlab_api::api::DatabaseView {
    use ownlab_api::api::BackupStatus;
    let spec = &rec.spec;
    let w = p.workloads.get(&spec.name);
    let instances = d.instances_of(project, &spec.name);
    let current = instances.first();
    let (version, busy, maintenance, next_backup, error) = d.dbs.with(project, &spec.name, |s| {
        (
            s.version.clone(),
            s.busy,
            s.maintenance,
            s.next_backup.as_ref().map(|(_, t)| *t),
            s.error.clone(),
        )
    });
    let stopped = w.is_some_and(|w| w.stopped);
    let state = if maintenance {
        "restoring".to_owned()
    } else if stopped
        && current.is_none_or(|i| matches!(i.state, InstanceState::Exited | InstanceState::Failed))
    {
        "stopped".to_owned()
    } else {
        current.map_or_else(
            || "pending".to_owned(),
            |i| crate::events::state_name(i.state),
        )
    };
    let mine: Vec<_> = backups.iter().filter(|b| b.database == spec.name).collect();
    let mut warnings = Vec::new();
    if let Some(w) = w {
        warnings.extend(d.port_warnings(&w.spec));
    }
    if let Some(e) = d
        .rt()
        .start_errors
        .get(&(project.clone(), spec.name.clone()))
    {
        warnings.push(format!("the server cannot start: {e}"));
    }
    if state == "running"
        && let Some(e) = error
    {
        warnings.push(e);
    }
    ownlab_api::api::DatabaseView {
        project: project.clone(),
        spec: spec.clone(),
        origin: rec.origin,
        state,
        instance: current
            .filter(|i| !matches!(i.state, InstanceState::Exited | InstanceState::Failed))
            .map(|i| i.name.clone()),
        stopped,
        host: host(spec),
        port: spec.engine.port(),
        version,
        volume_bytes: d.volumes.usage(project.as_str(), spec.name.as_str()),
        backups: mine
            .iter()
            .filter(|b| b.status == BackupStatus::Succeeded)
            .count(),
        backup_bytes: mine.iter().map(|b| b.bytes).sum(),
        last_backup: mine
            .iter()
            .filter(|b| b.status == BackupStatus::Succeeded)
            .filter_map(|b| b.finished_at)
            .max(),
        next_backup: spec
            .backup
            .as_ref()
            .and(next_backup)
            .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok()),
        busy: busy.map(str::to_owned),
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use bytesize::ByteSize;
    use ownlab_api::api::Origin;

    use super::*;
    use crate::store::DatabaseRecord;

    fn db(toml: &str) -> DatabaseSpec {
        let m = ownlab_api::Manifest::from_toml(&format!("[[database]]\n{toml}"))
            .unwrap_or_else(|e| panic!("{e}"));
        m.databases[0].clone()
    }

    fn project(specs: &[DatabaseSpec]) -> Project {
        let mut p = Project::default();
        for s in specs {
            p.databases.insert(
                s.name.clone(),
                DatabaseRecord {
                    spec: s.clone(),
                    origin: Origin::Cli,
                },
            );
        }
        p
    }

    #[test]
    fn makes_a_workload_volume_and_secrets() {
        let spec = db("name = \"app-db\"\nconfig = { max_connections = 50, jit = false }");
        let mut p = project(std::slice::from_ref(&spec));
        materialize(&mut p).unwrap();

        let w = &p.workloads[&spec.name];
        assert_eq!(w.database.as_ref(), Some(&spec.name));
        assert_eq!(w.spec.image, "cgr.dev/chainguard/postgres:latest");
        assert_eq!(w.spec.restart, RestartPolicy::Always);
        assert_eq!(w.spec.mounts[0].path, DATABASE_MOUNT);
        assert_eq!(
            w.spec.command.as_deref().unwrap(),
            [
                "-c",
                "jit=off",
                "-c",
                "max_connections=50",
                "-c",
                "shared_preload_libraries=pg_stat_statements"
            ]
        );
        assert!(matches!(
            &w.spec.env["POSTGRES_PASSWORD"],
            EnvValue::Secret { secret } if secret.as_str() == "app-db-password"
        ));
        assert!(matches!(&w.spec.env["POSTGRES_DB"], EnvValue::Literal(v) if v == "app_db"));
        assert_eq!(p.volumes[&spec.name].spec.size, ByteSize::gib(10));

        let pw = p.secrets[&"app-db-password".parse::<Name>().unwrap()]
            .value
            .clone();
        assert_eq!(pw.len(), 32);
        assert_eq!(
            p.secrets[&"app-db-url".parse::<Name>().unwrap()].value,
            format!("postgres://postgres:{pw}@app-db.default.ownlab.internal:5432/app_db")
        );

        // On the default network when it names none, as the daemon would
        // put it: so its spec doesn't change from one commit to the next.
        assert_eq!(w.spec.networks, ["default".parse::<Name>().unwrap()]);

        // Nothing changes the second time; the password is kept.
        let before = p.clone();
        materialize(&mut p).unwrap();
        assert_eq!(p, before);

        // A new setting restarts the server; a backup schedule doesn't.
        let generation = p.workloads[&spec.name].generation;
        p.databases.get_mut(&spec.name).unwrap().spec.backup =
            Some(ownlab_api::resource::BackupPolicy {
                schedule: "0 3 * * *".into(),
                timezone: None,
                keep: 3,
            });
        materialize(&mut p).unwrap();
        assert_eq!(p.workloads[&spec.name].generation, generation);
        p.databases.get_mut(&spec.name).unwrap().spec.config.insert(
            "work_mem".into(),
            ownlab_api::resource::SettingValue::Str("8MB".into()),
        );
        materialize(&mut p).unwrap();
        assert_eq!(p.workloads[&spec.name].generation, generation + 1);

        // Exports show the database, not what it is made of.
        let m = p.to_manifest(&"p".parse().unwrap());
        assert_eq!(m.databases.len(), 1);
        assert!(m.workloads.is_empty() && m.volumes.is_empty() && m.secrets.is_empty());
        m.validate().unwrap();

        // Deleting the database takes its records with it.
        p.databases.clear();
        materialize(&mut p).unwrap();
        assert!(p.workloads.is_empty() && p.volumes.is_empty() && p.secrets.is_empty());
    }

    #[test]
    fn timescaledb_server() {
        let spec: DatabaseSpec = toml::from_str(
            "name = \"ts\"\nengine = \"timescaledb\"\nmemory = \"2GiB\"\ncpus = 2\n\
             [config]\nshared_preload_libraries = \"pg_cron\"\n",
        )
        .unwrap();
        let w = workload_spec(&spec);
        assert_eq!(w.image, "docker.io/timescale/timescaledb:latest-pg18");
        let args = w.command.unwrap().join(" ");
        assert!(
            args.contains("shared_preload_libraries=pg_cron,timescaledb,pg_stat_statements"),
            "{args}"
        );
        assert!(args.contains("timescaledb.telemetry_level=off"), "{args}");
        let env = |k: &str| match &w.env[k] {
            EnvValue::Literal(v) => v.clone(),
            EnvValue::Secret { .. } => panic!("{k} is a secret"),
        };
        assert_eq!(env("TS_TUNE_MEMORY"), "2048MB");
        assert_eq!(env("TS_TUNE_NUM_CPUS"), "2");
        assert_eq!(env("TS_TUNE_MAX_CONNS"), "100");

        // Plain Postgres gets none of it.
        let pg: DatabaseSpec = toml::from_str("name = \"pg\"").unwrap();
        let w = workload_spec(&pg);
        assert!(!w.env.contains_key("TS_TUNE_MEMORY"));
        assert!(!w.command.unwrap().join(" ").contains("timescaledb"));
    }

    #[test]
    fn query_stats_joins_preloaded_libraries() {
        let spec = db("name = \"a\"\nconfig = { shared_preload_libraries = \"auto_explain\" }");
        let w = workload_spec(&spec);
        assert_eq!(
            w.command.unwrap(),
            [
                "-c",
                "shared_preload_libraries=auto_explain,pg_stat_statements"
            ]
        );
        let off = db("name = \"a\"\nquery_stats = false");
        assert!(workload_spec(&off).command.is_none());
    }

    #[test]
    fn refuses_to_take_over_other_resources() {
        let spec = db("name = \"a\"");
        let mut p = project(std::slice::from_ref(&spec));
        p.secrets.insert(
            "a-password".parse().unwrap(),
            SecretRecord {
                value: "x".into(),
                updated_at: OffsetDateTime::now_utc(),
                origin: Origin::Cli,
                database: None,
            },
        );
        assert!(materialize(&mut p).is_err());
    }

    #[test]
    fn fixed_fields() {
        let a = project(&[db("name = \"a\"")]);
        let b = project(&[db("name = \"a\"\nstorage = \"20GiB\"\nuser = \"admin\"")]);
        let problems = change_problems(&a, &b);
        let paths: Vec<_> = problems.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["database[a].storage", "database[a].user"]);
        assert_eq!(change_problems(&a, &a), []);
    }
}
