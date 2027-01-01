//! Backups and restores.
//!
//! A backup is a logical dump taken while the server runs: the roles and
//! other cluster-wide objects (`pg_dumpall --globals-only`), and each
//! database in `pg_dump`'s custom format (compressed, each one a consistent
//! snapshot). The tools are the server's own, run in its guest through the
//! guest agent and streamed to `backups/<project>/<id>/` on the host, so
//! nothing is installed and the dump always matches the server's version.
//! Logical dumps also move between major versions, so a restore is the way
//! to upgrade to a newer Postgres image.
//!
//! A restore replaces a database's data with a backup's, from any database
//! of the project: it takes a backup of the current data first, cuts the
//! database off from clients, moves its volume to the trash, starts the
//! server on a fresh volume (a new cluster), and loads the dump into it
//! (`psql` for the roles, `pg_restore --create` for each database). If that
//! fails, or the daemon stops meanwhile, the old data comes back
//! ([`roll_back`]) before clients do.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ownlab_api::api::{
    BackupStatus, BackupTrigger, BackupView, Origin, RestoreReport, TrashedResource,
};
use ownlab_api::name::Name;
use ownlab_api::resource::{DatabaseEngine, DatabaseSpec};
use ownlab_api::status::InstanceState;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::exec;
use crate::api::{ConflictError, NotFoundError};
use crate::daemon::{Daemon, JobState};
use crate::store::Project;

/// What a backup's directory holds, in `backup.json`.
#[derive(Debug, Serialize, Deserialize)]
struct Contents {
    format: u32,
    engine: String,
    server_version: String,
    /// The superuser the dump was taken as.
    user: String,
    /// Roles, tablespaces, and settings (`pg_dumpall --globals-only`).
    globals: String,
    databases: Vec<DumpedDatabase>,
}

#[derive(Debug, Serialize, Deserialize)]
struct DumpedDatabase {
    name: String,
    /// `pg_dump -Fc` output.
    file: String,
}

const CONTENTS: &str = "backup.json";

/// Where a backup's files are.
pub fn dir(d: &Daemon, project: &Name, id: &str) -> PathBuf {
    d.cfg
        .data_dir
        .join("backups")
        .join(project.as_str())
        .join(id)
}

/// A new backup id: sortable by time, readable, unique.
fn new_id() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}-{}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        crate::daemon::random_suffix()
    )
}

/// Environment for the server's client tools: sign in as the superuser
/// over TCP on the guest's loopback (where the image's entrypoint only
/// listens once the server is really up, not during initialization).
fn client_env<'a>(spec: &'a DatabaseSpec, password: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("PGUSER", spec.user()),
        ("PGPASSWORD", password),
        ("PGHOST", "127.0.0.1"),
        ("PGPORT", "5432"),
        ("PGCONNECT_TIMEOUT", "10"),
        ("PGOPTIONS", super::UNTRACKED),
    ]
}

/// Start a backup of `db`: record it and run it, now (`wait`) or in the
/// background. Returns it as it is when this returns.
pub async fn start(
    d: &Arc<Daemon>,
    project: &Name,
    db: &Name,
    trigger: BackupTrigger,
    wait: bool,
) -> Result<BackupView> {
    let spec = d
        .store
        .load_project(project)?
        .databases
        .get(db)
        .map(|r| r.spec.clone())
        .ok_or_else(|| NotFoundError(format!("database `{db}`")))?;
    if super::server(d, project, db).is_none() {
        bail!(ConflictError(format!(
            "database `{db}` is not running; start it to back it up"
        )));
    }
    // About as large as the one before.
    let all = d.store.backups(project)?;
    let last = all.iter().filter(|b| b.database == *db);
    let last = last.max_by_key(|b| b.started_at).map_or(0, |b| b.bytes);
    crate::quota::check_more(d, project, last).await?;
    let busy = super::begin(d, project, db, "backup")?;
    let b = BackupView {
        id: new_id(),
        project: project.clone(),
        database: db.clone(),
        status: BackupStatus::Running,
        trigger,
        started_at: OffsetDateTime::now_utc(),
        finished_at: None,
        bytes: 0,
        databases: Vec::new(),
        server_version: None,
        error: None,
    };
    d.store.put_backup(&b)?;
    let task = {
        let d = d.clone();
        let b = b.clone();
        async move {
            let done = take(&d, b, &spec).await;
            drop(busy);
            done
        }
    };
    if wait {
        return Ok(task.await);
    }
    tokio::spawn(task);
    Ok(b)
}

/// Take a recorded backup; returns its final record. The caller holds the
/// database's busy mark.
async fn take(d: &Arc<Daemon>, mut b: BackupView, spec: &DatabaseSpec) -> BackupView {
    tracing::info!(project = %b.project, database = %b.database, id = %b.id, "backup started");
    d.events.emit(crate::events::event(
        &b.project,
        "database",
        b.database.as_str(),
        None,
        "backup-started",
        Some(b.id.clone()),
    ));
    let final_dir = dir(d, &b.project, &b.id);
    let partial = final_dir.with_extension("partial");
    match dump(d, &b, spec, &partial).await {
        Ok(contents) => match put_in_place(&partial, &final_dir).await {
            Ok(()) => {
                b.status = BackupStatus::Succeeded;
                b.bytes = dir_size(&final_dir);
                b.databases = contents.databases.into_iter().map(|x| x.name).collect();
                b.server_version = Some(contents.server_version);
            }
            Err(e) => {
                b.status = BackupStatus::Failed;
                b.error = Some(format!("storing the backup: {e}"));
            }
        },
        Err(e) => {
            b.status = BackupStatus::Failed;
            b.error = Some(format!("{e:#}"));
        }
    }
    if b.status != BackupStatus::Succeeded {
        let _ = tokio::fs::remove_dir_all(&partial).await;
    }
    b.finished_at = Some(OffsetDateTime::now_utc());
    if let Err(e) = d.store.put_backup(&b) {
        tracing::error!(id = %b.id, "saving the backup record: {e:#}");
    }
    let (action, detail) = match b.status {
        BackupStatus::Succeeded => (
            "backed-up",
            format!("{} ({})", b.id, bytesize::ByteSize(b.bytes)),
        ),
        _ => (
            "backup-failed",
            format!("{}: {}", b.id, b.error.as_deref().unwrap_or("failed")),
        ),
    };
    tracing::info!(project = %b.project, database = %b.database, "{action}: {detail}");
    d.events.emit(crate::events::event(
        &b.project,
        "database",
        b.database.as_str(),
        None,
        action,
        Some(detail),
    ));
    if b.trigger == BackupTrigger::Schedule {
        prune(d, &b.project, &b.database, spec);
    }
    b
}

async fn put_in_place(partial: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    tokio::fs::rename(partial, to).await?;
    match to.parent() {
        Some(parent) => sync(parent).await,
        None => Ok(()),
    }
}

/// Dump every database of the server into `to`.
async fn dump(
    d: &Daemon,
    b: &BackupView,
    spec: &DatabaseSpec,
    to: &std::path::Path,
) -> Result<Contents> {
    let (instance, _) = super::server(d, &b.project, &b.database).context("the server stopped")?;
    let password = super::password(d, &b.project, spec)?;
    let env = client_env(spec, &password);
    let psql = |sql: &'static str| {
        let env = env.clone();
        let instance = instance.clone();
        async move {
            exec::output(
                d,
                &instance,
                &["psql", "-XAtq", "-d", "template1", "-c", sql],
                &env,
            )
            .await
        }
    };
    let server_version = psql("show server_version").await?.trim().to_owned();
    let names: Vec<String> =
        psql("select datname from pg_database where datallowconn and not datistemplate order by 1")
            .await?
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();

    let _ = tokio::fs::remove_dir_all(to).await;
    tokio::fs::create_dir_all(to).await?;
    let mut contents = Contents {
        format: 1,
        engine: spec.engine.to_string(),
        server_version,
        user: spec.user().to_owned(),
        globals: "globals.sql".into(),
        databases: Vec::new(),
    };
    let mut out = tokio::fs::File::create(to.join(&contents.globals)).await?;
    exec::run(
        d,
        &instance,
        &["pg_dumpall", "--globals-only", "-l", "template1"],
        &env,
        None,
        &mut out,
    )
    .await?
    .ok("pg_dumpall")?;
    out.sync_all().await?;

    for (i, name) in names.iter().enumerate() {
        let file = format!("db-{i}.dump");
        let mut out = tokio::fs::File::create(to.join(&file)).await?;
        // The name goes in the environment: as `-d` it could read as a
        // connection string.
        let mut env = env.clone();
        env.push(("PGDATABASE", name));
        exec::run(d, &instance, &["pg_dump", "-Fc"], &env, None, &mut out)
            .await?
            .ok(&format!("pg_dump of `{name}`"))?;
        out.sync_all().await?;
        contents.databases.push(DumpedDatabase {
            name: name.clone(),
            file,
        });
    }
    let path = to.join(CONTENTS);
    tokio::fs::write(&path, serde_json::to_vec_pretty(&contents)?).await?;
    // Older backups are deleted once this one is recorded: it has to be on
    // disk by then.
    sync(&path).await?;
    sync(to).await?;
    Ok(contents)
}

/// Have what was written to a file, or the names in a directory, on disk.
async fn sync(path: &std::path::Path) -> std::io::Result<()> {
    tokio::fs::File::open(path).await?.sync_all().await
}

fn dir_size(path: &std::path::Path) -> u64 {
    std::fs::read_dir(path)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

/// The scheduled backups of a database that are to go: all but the newest
/// `keep` that succeeded and a few that failed, for the record.
fn outdated<'a>(all: &'a [BackupView], db: &Name, keep: usize) -> Vec<&'a BackupView> {
    let scheduled = |status: BackupStatus| {
        let of_db = all.iter().filter(|b| b.database == *db);
        let mut v: Vec<&BackupView> = of_db
            .filter(|b| b.trigger == BackupTrigger::Schedule && b.status == status)
            .collect();
        v.sort_by_key(|b| std::cmp::Reverse(b.started_at));
        v
    };
    let succeeded = scheduled(BackupStatus::Succeeded).into_iter();
    let failed = scheduled(BackupStatus::Failed).into_iter();
    succeeded.skip(keep.max(1)).chain(failed.skip(5)).collect()
}

/// Delete the [`outdated`] ones.
fn prune(d: &Daemon, project: &Name, db: &Name, spec: &DatabaseSpec) {
    let keep = spec.backup.as_ref().map_or(7, |b| b.keep) as usize;
    let Ok(all) = d.store.backups(project) else {
        return;
    };
    for b in outdated(&all, db, keep) {
        if let Err(e) = delete_files(d, b) {
            tracing::warn!(id = %b.id, "deleting an old backup: {e:#}");
            continue;
        }
        tracing::info!(%project, database = %db, id = %b.id, "deleted old scheduled backup");
    }
}

fn delete_files(d: &Daemon, b: &BackupView) -> Result<()> {
    let path = dir(d, &b.project, &b.id);
    match std::fs::remove_dir_all(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
    }
    d.store.delete_backup(&b.project, &b.id)?;
    Ok(())
}

/// Delete a backup and its files.
pub fn delete(d: &Daemon, project: &Name, id: &str) -> Result<BackupView> {
    let b = find(d, project, id)?;
    if b.status == BackupStatus::Running {
        bail!(ConflictError(format!("backup {id} is still running")));
    }
    delete_files(d, &b)?;
    d.events.emit(crate::events::event(
        project,
        "database",
        b.database.as_str(),
        None,
        "backup-deleted",
        Some(id.to_owned()),
    ));
    Ok(b)
}

pub fn find(d: &Daemon, project: &Name, id: &str) -> Result<BackupView> {
    d.store
        .backups(project)?
        .into_iter()
        .find(|b| b.id == id)
        .ok_or_else(|| NotFoundError(format!("backup `{id}`")).into())
}

/// Backups the daemon was taking when it stopped never finished.
pub fn recover(d: &Daemon) -> Result<()> {
    for mut b in d.store.all_backups()? {
        if b.status == BackupStatus::Running {
            // While it is known to be there.
            let _ = std::fs::remove_dir_all(dir(d, &b.project, &b.id).with_extension("partial"));
            b.status = BackupStatus::Failed;
            b.error = Some("the daemon stopped during the backup".into());
            b.finished_at = Some(OffsetDateTime::now_utc());
            d.store.put_backup(&b)?;
        }
    }
    Ok(())
}

/// Start scheduled backups that are due.
pub fn schedule(d: &Arc<Daemon>, projects: &BTreeMap<Name, Arc<Project>>) {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    for (project, p) in projects {
        for rec in p.databases.values() {
            let name = &rec.spec.name;
            let Some(policy) = &rec.spec.backup else {
                d.dbs.with(project, name, |s| s.next_backup = None);
                continue;
            };
            let key = format!(
                "{}|{}",
                policy.schedule,
                policy.timezone.as_deref().unwrap_or_default()
            );
            let due = d.dbs.with(project, name, |s| {
                let known = s.next_backup.as_ref().filter(|job| job.key == key);
                let due = crate::sched::due_at(known, now)?;
                let timezone = policy.timezone.as_deref();
                s.next_backup = Some(JobState {
                    key,
                    since: now,
                    next: ownlab_sched::next_after(&policy.schedule, timezone, now)
                        .unwrap_or(i64::MAX),
                });
                Some(due)
            });
            if due != Some(true) {
                continue;
            }
            let d = d.clone();
            let (project, name) = (project.clone(), name.clone());
            tokio::spawn(async move {
                if let Err(e) = start(&d, &project, &name, BackupTrigger::Schedule, true).await {
                    tracing::warn!(%project, database = %name, "scheduled backup: {e:#}");
                    d.events.emit(crate::events::event(
                        &project,
                        "database",
                        name.as_str(),
                        None,
                        "backup-skipped",
                        Some(format!("{e:#}")),
                    ));
                }
            });
        }
    }
}

/// How long a restore waits for the server to come up on its new volume.
const READY_WAIT: Duration = Duration::from_secs(180);

/// Replace `target`'s data with backup `id`'s.
pub async fn restore(
    d: &Arc<Daemon>,
    project: &Name,
    target: &Name,
    id: &str,
    skip_backup: bool,
) -> Result<RestoreReport> {
    let spec = d
        .store
        .load_project(project)?
        .databases
        .get(target)
        .map(|r| r.spec.clone())
        .ok_or_else(|| NotFoundError(format!("database `{target}`")))?;
    let b = find(d, project, id)?;
    if b.status != BackupStatus::Succeeded {
        bail!(ConflictError(format!("backup {id} did not succeed")));
    }
    let from = dir(d, project, id);
    let contents: Contents = serde_json::from_slice(
        &tokio::fs::read(from.join(CONTENTS))
            .await
            .with_context(|| format!("reading backup {id}"))?,
    )?;
    compatible(d, project, &spec, &contents)?;

    // A safety net first: the data being replaced, as a backup.
    let pre_restore_backup = if skip_backup || super::server(d, project, target).is_none() {
        None
    } else {
        let pre = start(d, project, target, BackupTrigger::PreRestore, true).await?;
        if pre.status != BackupStatus::Succeeded {
            bail!(
                "couldn't back up the current data first ({}); restore without that backup to \
                 go on anyway",
                pre.error.as_deref().unwrap_or("failed")
            );
        }
        Some(pre.id)
    };

    let busy = super::begin(d, project, target, "restore")?;
    tracing::info!(%project, database = %target, backup = %id, "restore started");
    d.events.emit(crate::events::event(
        project,
        "database",
        target.as_str(),
        None,
        "restore-started",
        Some(format!("from backup {id}")),
    ));
    // Clients are cut off until the data is back.
    d.dbs.with(project, target, |s| {
        s.maintenance = true;
        s.last = None;
    });
    crate::network::refresh(d).await;

    let mut result = async {
        // What an earlier restore left, if it couldn't be undone then.
        roll_back(d, project, target).await?;
        replace_and_load(d, project, &spec, &from, &contents).await
    }
    .await;
    if let Err(e) = result {
        result = Err(match roll_back(d, project, target).await {
            Ok(()) => e.context("the restore failed, and the database has its previous data again"),
            Err(back) => e.context(format!(
                "the restore failed, and so did bringing back the previous data ({back:#}); the \
                 database stays cut off until another restore, or a restart of the daemon, does it"
            )),
        });
    }
    drop(busy);
    crate::network::refresh(d).await;
    let (previous_data, warnings) = match result {
        Ok(v) => v,
        Err(e) => {
            d.events.emit(crate::events::event(
                project,
                "database",
                target.as_str(),
                None,
                "restore-failed",
                Some(format!("{e:#}")),
            ));
            return Err(e);
        }
    };
    d.events.emit(crate::events::event(
        project,
        "database",
        target.as_str(),
        None,
        "restored",
        Some(format!("from backup {id}")),
    ));
    tracing::info!(%project, database = %target, backup = %id, "restored");
    Ok(RestoreReport {
        previous_data,
        pre_restore_backup,
        warnings,
    })
}

/// Stop a database's server and wait until it has let go of its volume.
async fn stop_server(d: &Arc<Daemon>, project: &Name, db: &Name) -> Result<()> {
    d.mutate(project, |p| {
        p.workloads
            .get_mut(db)
            .context("the database's workload is missing")?
            .stopped = true;
        Ok(())
    })
    .await?;
    let live = || -> Vec<String> {
        d.rt()
            .instances
            .values()
            .filter(|i| i.live() && i.belongs_to(project, db))
            .map(|i| i.status.name.clone())
            .collect()
    };
    for n in live() {
        d.request_stop(&n);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    while !live().is_empty() {
        if tokio::time::Instant::now() > deadline {
            bail!("the server did not stop");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(())
}

/// Stop a database's server and hold `write_lock`, with which it stays
/// stopped: someone may have started it while this waited for the lock. The
/// server would then go on with a volume that is replaced under it.
pub(crate) async fn stopped<'a>(
    d: &'a Arc<Daemon>,
    project: &Name,
    db: &Name,
) -> Result<tokio::sync::MutexGuard<'a, ()>> {
    for _ in 0..5 {
        stop_server(d, project, db).await?;
        let guard = d.write_lock.lock().await;
        let p = d.store.load_project(project)?;
        let started = p.workloads.get(db).is_some_and(|w| !w.stopped);
        let running = {
            let rt = d.rt();
            let mut instances = rt.instances.values();
            instances.any(|i| i.live() && i.belongs_to(project, db))
        };
        if !started && !running {
            return Ok(guard);
        }
    }
    bail!("the server is started again and again");
}

/// Undo a restore that didn't finish: the database gets the data back that
/// was in its way, and its server starts again.
pub async fn roll_back(d: &Arc<Daemon>, project: &Name, db: &Name) -> Result<()> {
    let restoring = |p: &Project| p.databases.get(db).and_then(|r| r.restoring.clone());
    let _guard = if restoring(&*d.store.load_project(project)?).is_some() {
        stopped(d, project, db).await?
    } else {
        d.write_lock.lock().await
    };
    let old = d.store.load_project(project)?;
    let mut marked = Project::clone(&old);
    let undone = restoring(&old);
    if let Some(rec) = undone.as_ref().and_then(|id| marked.trash.get_mut(id)) {
        // Nothing uses the place before the records are saved, too; until
        // then this can be done again.
        rec.at = Some(db.clone());
        d.store.save_project(project, &old, &marked)?;
    }
    let mut new = Project::clone(&marked);
    if let Some(id) = undone {
        let drive = old.databases.get(db).and_then(|r| r.spec.drive.as_ref());
        d.volumes_on(drive)?
            .put_back(project.as_str(), &id, db.as_str())
            .await?;
        if let (Some(rec), Some(v)) = (new.trash.remove(&id), new.volumes.get_mut(db))
            && let TrashedResource::Volume(spec) = rec.resource
        {
            v.spec = spec;
        }
        if let Some(rec) = new.databases.get_mut(db) {
            rec.restoring = None;
        }
    }
    if let Some(w) = new.workloads.get_mut(db) {
        w.stopped = false;
    }
    d.commit(project, &marked, new).await?;
    Ok(())
}

/// Undo the restores the daemon was doing when it stopped. Runs before any
/// instance starts.
pub async fn recover_restores(d: &Arc<Daemon>) -> Result<()> {
    for (project, p) in d.store.all()? {
        for (db, _) in p.databases.iter().filter(|(_, r)| r.restoring.is_some()) {
            match roll_back(d, &project, db).await {
                Ok(()) => tracing::warn!(
                    %project,
                    database = %db,
                    "the daemon stopped while restoring a backup: the previous data is back"
                ),
                Err(e) => tracing::error!(%project, database = %db, "undoing a restore: {e:#}"),
            }
        }
    }
    Ok(())
}

/// Stop the server, swap its volume for a fresh one, start it, and load
/// the backup. Returns the trash id of the old data and the warnings.
async fn replace_and_load(
    d: &Arc<Daemon>,
    project: &Name,
    spec: &DatabaseSpec,
    from: &std::path::Path,
    contents: &Contents,
) -> Result<(String, Vec<String>)> {
    let target = &spec.name;
    // The old data goes to the trash; the database gets a new volume of
    // its name (made by `materialize` on commit) and starts again.
    let trash_id = {
        let _guard = stopped(d, project, target).await?;
        let old = d.store.load_project(project)?;
        let mut new = Project::clone(&old);
        // A server that never started has no image yet. Make one, so there
        // always is something to put back.
        d.volumes_on(spec.drive.as_ref())?
            .ensure(project.as_str(), target.as_str(), spec.storage.as_u64())
            .await?;
        let id = crate::trash::take(&mut new, crate::trash::Kind::Volume, target, Origin::Cli)?;
        new.databases
            .get_mut(target)
            .context("the database was deleted")?
            .restoring = Some(id.clone());
        if let Some(w) = new.workloads.get_mut(target) {
            w.stopped = false;
        }
        d.commit(project, &old, new).await?;
        id
    };
    d.rt().instances.retain(|_, i| {
        !(i.finished && i.status.project == *project && i.status.workload == *target)
    });
    d.reconcile.notify_one();

    let instance = wait_ready(d, project, spec).await?;
    let password = super::password(d, project, spec)?;
    let env = client_env(spec, &password);
    let mut warnings = Vec::new();

    // Roles first: databases refer to them. The superuser exists already.
    let mut globals = tokio::fs::File::open(from.join(&contents.globals)).await?;
    let done = exec::run(
        d,
        &instance,
        &["psql", "-Xq", "-d", "template1", "-f", "-"],
        &env,
        Some(&mut globals),
        &mut tokio::io::sink(),
    )
    .await?;
    warnings.extend(problems(&done.stderr).filter(|l| !l.contains("already exists")));
    // The backup's roles carry their passwords, the superuser's included:
    // make that one the secret's again.
    set_password(d, &instance, spec, &password, &env).await?;

    // TimescaleDB wants to know it is being restored into (its catalog and
    // background jobs would otherwise act on half-loaded hypertables).
    let restoring = match spec.engine.extension() {
        Some("timescaledb") => format!("{} -c timescaledb.restoring=on", super::UNTRACKED),
        _ => super::UNTRACKED.to_owned(),
    };
    let restore_env: Vec<(&str, &str)> = env
        .iter()
        .filter(|(k, _)| *k != "PGOPTIONS")
        .copied()
        .chain([("PGOPTIONS", restoring.as_str())])
        .collect();
    for db in &contents.databases {
        let mut dump = tokio::fs::File::open(from.join(&db.file)).await?;
        // `--create --clean` recreates each database from the dump, the
        // ones the new cluster already has (`postgres`, the initial one)
        // included, connected to template1 meanwhile.
        let done = exec::run(
            d,
            &instance,
            &[
                "pg_restore",
                "--create",
                "--clean",
                "--if-exists",
                "--no-password",
                "-d",
                "template1",
            ],
            &restore_env,
            Some(&mut dump),
            &mut tokio::io::sink(),
        )
        .await?;
        let done = finished_restoring(done).with_context(|| format!("restoring `{}`", db.name))?;
        warnings.extend(problems(&done.stderr).map(|l| format!("{}: {l}", db.name)));
    }
    if spec.engine == DatabaseEngine::Timescaledb {
        for db in &contents.databases {
            let mut env = env.clone();
            env.push(("PGDATABASE", &db.name));
            // Restarts its background jobs (compression, retention,
            // continuous aggregates) where the extension is.
            let sql = "DO $$ BEGIN IF EXISTS (SELECT FROM pg_extension WHERE extname = \
                       'timescaledb') THEN PERFORM timescaledb_post_restore(); END IF; END $$";
            if let Err(e) = exec::run(
                d,
                &instance,
                &["psql", "-Xq", "-v", "ON_ERROR_STOP=1", "-c", sql],
                &env,
                None,
                &mut tokio::io::sink(),
            )
            .await
            .and_then(|r| r.ok("psql"))
            {
                warnings.push(format!(
                    "{}: finishing the TimescaleDB restore: {e:#}",
                    db.name
                ));
            }
        }
    }
    // Statistics aren't in a dump: gather them for the planner.
    if let Err(e) = exec::run(
        d,
        &instance,
        &["vacuumdb", "--all", "--analyze-only", "--quiet"],
        &env,
        None,
        &mut tokio::io::sink(),
    )
    .await
    .and_then(|r| r.ok("vacuumdb"))
    {
        warnings.push(format!("analyzing the restored databases: {e:#}"));
    }
    d.mutate(project, |p| {
        if let Some(rec) = p.databases.get_mut(target) {
            rec.restoring = None;
        }
        Ok(())
    })
    .await?;
    Ok((trash_id, warnings))
}

/// The major version in a `server_version` (`19.0`, `18.7 (Debian ...)`).
fn major(version: &str) -> Option<u32> {
    version
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|m| m.parse().ok())
}

/// Refuse, before anything is touched, a backup the database can't load:
/// one from a newer Postgres (dumps only load into the same or a newer
/// major version), or `TimescaleDB` data into a server without `TimescaleDB`.
fn compatible(d: &Daemon, project: &Name, spec: &DatabaseSpec, c: &Contents) -> Result<()> {
    if c.engine == DatabaseEngine::Timescaledb.to_string()
        && spec.engine != DatabaseEngine::Timescaledb
    {
        bail!(ConflictError(format!(
            "the backup holds TimescaleDB data; restore it into a database with engine \
             timescaledb, not `{}` ({})",
            spec.name, spec.engine
        )));
    }
    let target = d.dbs.with(project, &spec.name, |s| s.version.clone());
    if let (Some(from), Some(to)) = (major(&c.server_version), target.as_deref().and_then(major))
        && from > to
    {
        bail!(ConflictError(format!(
            "the backup is from Postgres {from} and `{}` runs Postgres {to}: a dump only loads \
             into the same or a newer version; restore it into a database with a newer image",
            spec.name
        )));
    }
    Ok(())
}

/// The end of what `pg_restore` says when it got through the whole dump
/// though some statements failed, for which it exits with 1 too.
const ERRORS_IGNORED: &str = "errors ignored on restore";

/// Fail if `pg_restore` gave up (a damaged dump, a lost connection).
fn finished_restoring(done: exec::Exited) -> Result<exec::Exited> {
    if done.stderr.contains(ERRORS_IGNORED) {
        return Ok(done);
    }
    done.ok("pg_restore")
}

/// Error lines of psql or `pg_restore` output, without the noise.
fn problems(stderr: &str) -> impl Iterator<Item = String> + '_ {
    stderr
        .lines()
        .filter(|l| l.contains("ERROR") || l.contains("error:"))
        .filter(|l| !l.contains(ERRORS_IGNORED))
        .map(|l| l.trim().to_owned())
        .take(50)
}

/// Wait for a database's server to run and accept connections over TCP.
async fn wait_ready(d: &Daemon, project: &Name, spec: &DatabaseSpec) -> Result<String> {
    let deadline = tokio::time::Instant::now() + READY_WAIT;
    loop {
        if tokio::time::Instant::now() > deadline {
            bail!(
                "the server did not come up on its new volume (see `ownlab logs {}`)",
                spec.name
            );
        }
        // A failure can be passing (an image's first-start scripts, then a
        // restart that finds the cluster made); a crash loop is not.
        let failed = d
            .rt()
            .instances
            .values()
            .filter(|i| {
                i.belongs_to(project, &spec.name) && i.status.state == InstanceState::Failed
            })
            .count();
        if failed >= 3 {
            bail!(
                "the server keeps failing to start on its new volume (see `ownlab logs {}`)",
                spec.name
            );
        }
        if let Some((instance, _)) = super::server(d, project, &spec.name) {
            let ready = exec::run(
                d,
                &instance,
                &["pg_isready", "-q", "-h", "127.0.0.1", "-p", "5432"],
                &[],
                None,
                &mut tokio::io::sink(),
            )
            .await;
            if ready.is_ok_and(|r| r.code == 0) {
                return Ok(instance);
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// `ALTER ROLE` the superuser's password to `password`.
async fn set_password(
    d: &Daemon,
    instance: &str,
    spec: &DatabaseSpec,
    password: &str,
    env: &[(&str, &str)],
) -> Result<()> {
    // Both are plain identifiers and alphanumeric (checked and generated):
    // no quoting needed, and the password stays off the command line.
    let sql = format!(
        "ALTER ROLE \"{}\" WITH PASSWORD '{}';\n",
        spec.user(),
        password.replace('\'', "''")
    );
    exec::run(
        d,
        instance,
        &[
            "psql",
            "-Xq",
            "-v",
            "ON_ERROR_STOP=1",
            "-d",
            "template1",
            "-f",
            "-",
        ],
        env,
        Some(&mut sql.as_bytes()),
        &mut tokio::io::sink(),
    )
    .await?
    .ok("psql")?;
    Ok(())
}

/// Make the superuser's password the secret's again, when the daemon can't
/// sign in with it (e.g. data restored from the trash under a database with
/// a new password). Uses the server's local socket, which the official
/// images trust. Tried once per instance.
pub async fn sync_password(d: &Daemon, project: &Name, spec: &DatabaseSpec, instance: &str) {
    let first = d.dbs.with(project, &spec.name, |s| {
        if s.password_checked.as_deref() == Some(instance) {
            false
        } else {
            s.password_checked = Some(instance.to_owned());
            true
        }
    });
    if !first {
        return;
    }
    let Ok(password) = super::password(d, project, spec) else {
        return;
    };
    let env = [("PGUSER", spec.user())];
    match set_password(d, instance, spec, &password, &env).await {
        Ok(()) => tracing::info!(
            %project,
            database = %spec.name,
            "set the superuser's password to the database's secret"
        ),
        Err(e) => tracing::warn!(
            %project,
            database = %spec.name,
            "the daemon can't sign in, and couldn't reset the password: {e:#}"
        ),
    }
}

/// A backup as a tar stream: `backup.json`, `globals.sql`, and a
/// `pg_dump -Fc` file per database.
pub fn archive(
    d: &Daemon,
    project: &Name,
    id: &str,
) -> Result<impl futures_util::Stream<Item = std::io::Result<bytes::Bytes>> + use<>> {
    let backup = find(d, project, id)?;
    if backup.status != BackupStatus::Succeeded {
        bail!(ConflictError(format!("backup {id} did not succeed")));
    }
    let root = dir(d, project, id);
    let mut files: Vec<(String, PathBuf, u64)> = std::fs::read_dir(&root)
        .with_context(|| format!("reading {}", root.display()))?
        .flatten()
        .filter_map(|e| {
            let len = e.metadata().ok()?.len();
            Some((e.file_name().to_string_lossy().into_owned(), e.path(), len))
        })
        .collect();
    files.sort();
    let prefix = format!("{}-{id}", backup.database);
    let mtime = backup.started_at.unix_timestamp().max(0).cast_unsigned();
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(8);
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt as _;
        for (name, path, len) in files {
            let mut header = tar::Header::new_gnu();
            if let Err(e) = header.set_path(format!("{prefix}/{name}")) {
                let _ = tx.send(Err(e)).await;
                return;
            }
            header.set_size(len);
            header.set_mode(0o644);
            header.set_mtime(mtime);
            header.set_cksum();
            if tx
                .send(Ok(bytes::Bytes::copy_from_slice(header.as_bytes())))
                .await
                .is_err()
            {
                return;
            }
            let mut file = match tokio::fs::File::open(&path).await {
                Ok(file) => file.take(len),
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            };
            let mut sent = 0u64;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match file.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        sent += n as u64;
                        if tx
                            .send(Ok(bytes::Bytes::copy_from_slice(&buf[..n])))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                }
            }
            if sent != len {
                let _ = tx
                    .send(Err(std::io::Error::other(format!(
                        "{name} changed while reading"
                    ))))
                    .await;
                return;
            }
            let pad = (512 - len % 512) % 512;
            if pad > 0 {
                #[allow(clippy::cast_possible_truncation)]
                let _ = tx
                    .send(Ok(bytes::Bytes::from(vec![0u8; pad as usize])))
                    .await;
            }
        }
        let _ = tx.send(Ok(bytes::Bytes::from(vec![0u8; 1024]))).await;
    });
    Ok(futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The model is `proofs/Ownlab/Upkeep.lean`.
    #[test]
    fn old_backups_are_pruned_as_the_model_says() {
        let backup = |text: &str| {
            let b: Vec<&str> = text.split('/').collect();
            let json = |s: &str| serde_json::Value::String(s.to_owned());
            BackupView {
                id: b[0].to_owned(),
                project: "p".parse().unwrap(),
                database: b[1].parse().unwrap(),
                trigger: serde_json::from_value(json(b[2])).unwrap(),
                status: serde_json::from_value(json(b[3])).unwrap(),
                started_at: OffsetDateTime::from_unix_timestamp(b[4].parse().unwrap()).unwrap(),
                finished_at: None,
                bytes: 0,
                databases: Vec::new(),
                server_version: None,
                error: None,
            }
        };
        let vectors = include_str!("../../testdata/upkeep.txt").lines();
        for line in vectors.filter(|l| l.starts_with("backups ")) {
            let l: Vec<&str> = line.split(' ').collect();
            let all = l[1].split(',').filter(|b| *b != "none").map(backup);
            let all: Vec<BackupView> = all.collect();
            let got = outdated(&all, &"a".parse().unwrap(), l[2].parse().unwrap());
            let got: Vec<&str> = got.iter().map(|b| b.id.as_str()).collect();
            let expected = l[3].split(',').filter(|b| *b != "none");
            assert_eq!(got, expected.collect::<Vec<_>>(), "{line}");
        }
    }

    #[test]
    fn ids_sort_by_time() {
        let a = new_id();
        assert_eq!(a.len(), "20261219-031500-abcde".len());
        assert!(a.as_bytes()[8] == b'-' && a.as_bytes()[15] == b'-');
    }

    #[test]
    fn major_versions() {
        assert_eq!(major("19.0"), Some(19));
        assert_eq!(major("18.7 (Debian 18.7-1.pgdg13+1)"), Some(18));
        assert_eq!(major(""), None);
    }

    #[test]
    fn a_restore_that_gave_up_fails() {
        let exited = |code, stderr: &str| exec::Exited {
            code,
            stderr: stderr.into(),
        };
        assert!(finished_restoring(exited(0, "")).is_ok());
        let some = "pg_restore: error: x\npg_restore: warning: errors ignored on restore: 1\n";
        assert!(finished_restoring(exited(1, some)).is_ok());
        let none = "pg_restore: error: input file does not appear to be a valid archive\n";
        assert!(finished_restoring(exited(1, none)).is_err());
    }

    #[test]
    fn problems_skip_the_summary() {
        let stderr = "pg_restore: error: could not execute query: ERROR:  role \"x\" does not exist\n\
                      pg_restore: warning: errors ignored on restore: 1\n\
                      psql:<stdin>:14: ERROR:  role \"postgres\" already exists\n\
                      some notice\n";
        let lines: Vec<String> = problems(stderr).collect();
        assert_eq!(lines.len(), 2);
    }
}
