//! Database stats, read over SQL from outside the guest: nothing is
//! installed in the server. The daemon connects as the superuser to the
//! server's address, reads the statistics views (`pg_stat_database`,
//! `pg_stat_activity`, `pg_stat_user_tables`, `pg_stat_statements` when it
//! is loaded, ...), and keeps a sampled history of the counters.

use std::time::Duration;

use anyhow::{Context, Result};
use ownlab_api::api::{DatabaseSample, DatabaseStats, DbDatabase, DbSession, DbStatement, DbTable};
use ownlab_api::name::Name;
use ownlab_api::resource::DatabaseSpec;
use serde::Deserialize;
use time::OffsetDateTime;

use crate::daemon::Daemon;
use crate::store::DatabaseRecord;

/// Marks the daemon's own statements, so stats leave them out.
const MARK: &str = "/* ownlab */";

/// Cumulative counters of one sample.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Counters {
    commits: f64,
    rollbacks: f64,
    blks_hit: f64,
    blks_read: f64,
    rows_read: f64,
    rows_written: f64,
    temp_bytes: f64,
    deadlocks: f64,
    #[serde(default)]
    wal_bytes: Option<f64>,
    active: u32,
    idle: u32,
    idle_in_transaction: u32,
    waiting: u32,
    max_connections: u32,
    size: f64,
    version: String,
    /// Unix seconds.
    started_at: i64,
    #[serde(skip)]
    at: Option<std::time::Instant>,
}

const SAMPLE: &str = "/* ownlab */ select json_build_object(
  'commits', (select coalesce(sum(xact_commit), 0) from pg_stat_database),
  'rollbacks', (select coalesce(sum(xact_rollback), 0) from pg_stat_database),
  'blks_hit', (select coalesce(sum(blks_hit), 0) from pg_stat_database),
  'blks_read', (select coalesce(sum(blks_read), 0) from pg_stat_database),
  'rows_read', (select coalesce(sum(tup_returned), 0) from pg_stat_database),
  'rows_written', (select coalesce(sum(tup_inserted + tup_updated + tup_deleted), 0)
                   from pg_stat_database),
  'temp_bytes', (select coalesce(sum(temp_bytes), 0) from pg_stat_database),
  'deadlocks', (select coalesce(sum(deadlocks), 0) from pg_stat_database),
  'wal_bytes', (select wal_bytes from pg_stat_wal),
  'active', (select count(*) from pg_stat_activity
             where backend_type = 'client backend' and pid <> pg_backend_pid()
               and state = 'active'),
  'idle', (select count(*) from pg_stat_activity
           where backend_type = 'client backend' and state = 'idle'),
  'idle_in_transaction', (select count(*) from pg_stat_activity
                          where backend_type = 'client backend'
                            and state like 'idle in transaction%'),
  'waiting', (select count(*) from pg_stat_activity where wait_event_type = 'Lock'),
  'max_connections', current_setting('max_connections')::int,
  'size', (select coalesce(sum(pg_database_size(oid)), 0) from pg_database
           where datallowconn),
  'version', current_setting('server_version'),
  'started_at', extract(epoch from pg_postmaster_start_time())::bigint
)::text";

/// Connect to a database of the server as its superuser.
async fn connect(
    ip: std::net::Ipv4Addr,
    spec: &DatabaseSpec,
    password: &str,
    dbname: &str,
) -> Result<tokio_postgres::Client, tokio_postgres::Error> {
    let mut cfg = tokio_postgres::Config::new();
    cfg.host(ip.to_string())
        .port(spec.engine.port())
        .user(spec.user())
        .password(password)
        .dbname(dbname)
        .application_name("ownlab")
        // Keep the daemon's own queries out of the query stats.
        .options(super::UNTRACKED)
        .connect_timeout(Duration::from_secs(5));
    let (client, conn) = cfg.connect(tokio_postgres::NoTls).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(client)
}

/// Connect to the maintenance database (`postgres`, or else the one the
/// database was created with, or else `template1`).
async fn connect_any(
    ip: std::net::Ipv4Addr,
    spec: &DatabaseSpec,
    password: &str,
) -> Result<(tokio_postgres::Client, String)> {
    let mut last = None;
    for db in [
        "postgres".to_owned(),
        spec.database(),
        "template1".to_owned(),
    ] {
        match connect(ip, spec, password, &db).await {
            Ok(c) => return Ok((c, db)),
            Err(e) => {
                let missing = e.as_db_error().is_some_and(|e| {
                    *e.code() == tokio_postgres::error::SqlState::INVALID_CATALOG_NAME
                });
                if !missing {
                    return Err(e.into());
                }
                last = Some(e);
            }
        }
    }
    Err(last.map_or_else(|| anyhow::anyhow!("no database to connect to"), Into::into))
}

async fn json<T: serde::de::DeserializeOwned>(c: &tokio_postgres::Client, sql: &str) -> Result<T> {
    let row = c.query_one(sql, &[]).await?;
    let text: Option<String> = row.get(0);
    Ok(serde_json::from_str(text.as_deref().unwrap_or("null"))?)
}

/// A friendlier reason for a failed connection.
fn reason(e: &anyhow::Error) -> String {
    if let Some(pg) = e
        .downcast_ref::<tokio_postgres::Error>()
        .and_then(tokio_postgres::Error::as_db_error)
    {
        if *pg.code() == tokio_postgres::error::SqlState::INVALID_PASSWORD {
            return "the daemon can't sign in to the server: its superuser password doesn't \
                    match the database's password secret"
                .into();
        }
        return format!("the server says: {}", pg.message());
    }
    format!("can't read stats from the server: {e:#}")
}

/// Take one sample of a running database and add it to its history.
pub async fn sample(d: &Daemon, project: &Name, rec: &DatabaseRecord) {
    let spec = &rec.spec;
    if d.dbs.in_maintenance(project, rec) {
        return;
    }
    let Some((instance, ip)) = super::server(d, project, &spec.name) else {
        d.dbs.with(project, &spec.name, |s| {
            s.last = None;
            s.error = None;
        });
        return;
    };
    let result = async {
        let password = super::password(d, project, spec)?;
        let (c, _) = connect_any(ip, spec, &password).await?;
        let mut n: Counters = json(&c, SAMPLE).await?;
        n.at = Some(std::time::Instant::now());
        anyhow::Ok(n)
    }
    .await;
    let n = match result {
        Ok(n) => n,
        Err(e) => {
            let starting = is_starting(&e);
            let auth = e
                .downcast_ref::<tokio_postgres::Error>()
                .and_then(tokio_postgres::Error::as_db_error)
                .is_some_and(|e| *e.code() == tokio_postgres::error::SqlState::INVALID_PASSWORD);
            if auth {
                // The data may come from elsewhere (a restored volume): make
                // the superuser's password the secret's again.
                super::backup::sync_password(d, project, spec, &instance).await;
            }
            d.dbs.with(project, &spec.name, |s| {
                // A server that is still starting isn't worth a warning.
                s.error = (!starting).then(|| reason(&e));
            });
            return;
        }
    };
    d.dbs.with(project, &spec.name, |s| {
        s.error = None;
        s.version = Some(n.version.clone());
        s.started_at = OffsetDateTime::from_unix_timestamp(n.started_at).ok();
        let point = match &s.last {
            Some((prev_instance, prev)) if *prev_instance == instance => rates(prev, &n),
            _ => None,
        };
        if let Some(point) = point {
            if s.history.len() == super::HISTORY {
                s.history.pop_front();
            }
            s.history.push_back(point);
        }
        s.last = Some((instance, n));
    });
}

/// Connection refused or the server still starting up.
fn is_starting(e: &anyhow::Error) -> bool {
    let Some(pg) = e.downcast_ref::<tokio_postgres::Error>() else {
        return false;
    };
    if let Some(db) = pg.as_db_error() {
        return *db.code() == tokio_postgres::error::SqlState::CANNOT_CONNECT_NOW;
    }
    let text = pg.to_string();
    text.contains("error connecting") || text.contains("Connection refused")
}

/// The point between two samples of the same server.
fn rates(a: &Counters, b: &Counters) -> Option<DatabaseSample> {
    let secs = b.at?.duration_since(a.at?).as_secs_f64();
    if secs <= 0.0 || b.started_at != a.started_at {
        return None;
    }
    let rate = |x: f64, y: f64| ((y - x) / secs).max(0.0);
    let hit = b.blks_hit - a.blks_hit;
    let read = b.blks_read - a.blks_read;
    Some(DatabaseSample {
        time: OffsetDateTime::now_utc(),
        commits: rate(a.commits, b.commits),
        rollbacks: rate(a.rollbacks, b.rollbacks),
        cache_hit: (hit + read > 0.0).then(|| hit / (hit + read)),
        rows_read: rate(a.rows_read, b.rows_read),
        rows_written: rate(a.rows_written, b.rows_written),
        wal_bytes: match (a.wal_bytes, b.wal_bytes) {
            (Some(x), Some(y)) => rate(x, y),
            _ => 0.0,
        },
        temp_bytes: rate(a.temp_bytes, b.temp_bytes),
        deadlocks: rate(a.deadlocks, b.deadlocks),
        active: b.active,
        idle: b.idle,
        idle_in_transaction: b.idle_in_transaction,
        waiting: b.waiting,
        max_connections: b.max_connections,
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        size: b.size as u64,
    })
}

const DATABASES: &str = "/* ownlab */ select coalesce(json_agg(d order by d.size desc), '[]')::text
from (
  select s.datname as name, pg_database_size(s.datid) as size, s.numbackends as connections,
         s.xact_commit as commits, s.xact_rollback as rollbacks,
         case when s.blks_hit + s.blks_read > 0
              then s.blks_hit::float8 / (s.blks_hit + s.blks_read) end as cache_hit,
         s.deadlocks, s.temp_bytes
  from pg_stat_database s join pg_database d on d.oid = s.datid
  where d.datallowconn and not d.datistemplate
) d";

const ACTIVITY: &str =
    "/* ownlab */ select coalesce(json_agg(a order by a.seconds desc nulls last), '[]')::text
from (
  select pid, datname as database, usename as user, client_addr::text as client,
         nullif(application_name, '') as application, state,
         case when wait_event is not null then wait_event_type || ': ' || wait_event end as wait,
         extract(epoch from now() - case when state = 'active' then query_start
                                         else coalesce(xact_start, state_change) end)::float8
           as seconds,
         left(query, 4000) as query
  from pg_stat_activity
  where backend_type = 'client backend' and pid <> pg_backend_pid()
    and state is distinct from 'idle' and query not like '/* ownlab */%'
  limit 100
) a";

const SETTINGS: &str = "/* ownlab */ select coalesce(json_agg(json_build_array(name, current_setting(name)) order by name), '[]')::text
from pg_settings
where name in ('max_connections', 'shared_buffers', 'effective_cache_size', 'work_mem',
               'maintenance_work_mem', 'wal_level', 'max_wal_size', 'checkpoint_timeout',
               'random_page_cost', 'shared_preload_libraries', 'autovacuum', 'timezone',
               'listen_addresses', 'jit', 'max_parallel_workers', 'statement_timeout')";

const TABLES: &str = "/* ownlab */ select coalesce(json_agg(t order by t.size desc), '[]')::text
from (
  select schemaname || '.' || relname as name, pg_total_relation_size(relid) as size,
         n_live_tup as rows, n_dead_tup as dead_rows, coalesce(seq_scan, 0) as seq_scans,
         coalesce(idx_scan, 0) as index_scans,
         greatest(last_vacuum, last_autovacuum) as last_vacuum,
         greatest(last_analyze, last_autoanalyze) as last_analyze
  from pg_stat_user_tables
  order by pg_total_relation_size(relid) desc
  limit 20
) t";

const STATEMENTS: &str =
    "/* ownlab */ select coalesce(json_agg(s order by s.total_ms desc), '[]')::text
from (
  select d.datname as database, left(s.query, 4000) as query, s.calls,
         s.total_exec_time as total_ms, s.mean_exec_time as mean_ms, s.rows,
         case when s.shared_blks_hit + s.shared_blks_read > 0
              then s.shared_blks_hit::float8 / (s.shared_blks_hit + s.shared_blks_read) end
           as cache_hit
  from pg_stat_statements s left join pg_database d on d.oid = s.dbid
  where s.query not like '/* ownlab */%'
  order by s.total_exec_time desc
  limit 25
) s";

/// Everything known about a database now: the sampled history plus a
/// fresh look at its databases, sessions, tables, and statements.
pub async fn detail(d: &Daemon, project: &Name, rec: &DatabaseRecord) -> DatabaseStats {
    let spec = &rec.spec;
    let mut out = d.dbs.with(project, &spec.name, |s| DatabaseStats {
        version: s.version.clone(),
        started_at: s.started_at,
        history: s.history.iter().cloned().collect(),
        error: s.error.clone(),
        ..DatabaseStats::default()
    });
    if d.dbs.in_maintenance(project, rec) {
        out.error = Some("a backup is being restored".into());
        return out;
    }
    let Some((_, ip)) = super::server(d, project, &spec.name) else {
        out.error = Some("the server is not running".into());
        return out;
    };
    if let Err(e) = fill(&mut out, ip, d, project, spec).await {
        out.error = Some(reason(&e));
    }
    out
}

async fn fill(
    out: &mut DatabaseStats,
    ip: std::net::Ipv4Addr,
    d: &Daemon,
    project: &Name,
    spec: &DatabaseSpec,
) -> Result<()> {
    let password = super::password(d, project, spec)?;
    let (c, maintenance_db) = connect_any(ip, spec, &password).await?;
    out.databases = json::<Vec<DbDatabase>>(&c, DATABASES)
        .await
        .context("reading pg_stat_database")?;
    out.activity = json::<Vec<DbSession>>(&c, ACTIVITY)
        .await
        .context("reading pg_stat_activity")?;
    out.settings = json(&c, SETTINGS).await.unwrap_or_default();
    out.xid_age = json(
        &c,
        &format!("{MARK} select max(age(datfrozenxid))::text from pg_database"),
    )
    .await
    .ok()
    .flatten();
    // Postgres 17 moved checkpoints to their own view.
    let checkpointer = format!(
        "{MARK} select json_build_array(num_timed, num_requested)::text from pg_stat_checkpointer"
    );
    let bgwriter = format!(
        "{MARK} select json_build_array(checkpoints_timed, checkpoints_req)::text from pg_stat_bgwriter"
    );
    out.checkpoints = match json(&c, &checkpointer).await {
        Ok(v) => Some(v),
        Err(_) => json(&c, &bgwriter).await.ok(),
    };
    out.statements = statements(&c, &maintenance_db, spec, &mut out.statements_note).await;

    // Tables live in each database: connect to the largest few.
    for db in out.databases.iter().take(8) {
        let Ok(c) = connect(ip, spec, &password, &db.name).await else {
            continue;
        };
        if let Ok(tables) = json::<Vec<DbTable>>(&c, TABLES).await {
            out.tables.extend(tables.into_iter().map(|t| DbTable {
                database: db.name.clone(),
                ..t
            }));
        }
    }
    out.tables.sort_by_key(|t| std::cmp::Reverse(t.size));
    out.tables.truncate(50);
    Ok(())
}

/// Top statements from `pg_stat_statements`. The extension's view is
/// created in the maintenance database (`postgres`) the first time it is
/// needed; the library itself is loaded by `query_stats`.
async fn statements(
    c: &tokio_postgres::Client,
    maintenance_db: &str,
    spec: &DatabaseSpec,
    note: &mut Option<String>,
) -> Vec<DbStatement> {
    let loaded: bool = json(
        c,
        &format!(
            "{MARK} select (current_setting('shared_preload_libraries') ~ \
             '(^|,)\\s*pg_stat_statements\\s*(,|$)')::text"
        ),
    )
    .await
    .unwrap_or(false);
    if !loaded {
        *note = Some(if spec.query_stats {
            "pg_stat_statements isn't loaded yet: the server restarts with it".into()
        } else {
            "query stats are off (`query_stats = false`)".into()
        });
        return Vec::new();
    }
    if maintenance_db != "postgres" {
        *note = Some("query stats need the `postgres` database, which is gone".into());
        return Vec::new();
    }
    if let Err(e) = c
        .batch_execute(&format!(
            "{MARK} create extension if not exists pg_stat_statements"
        ))
        .await
    {
        *note = Some(format!(
            "can't create the pg_stat_statements extension: {e}"
        ));
        return Vec::new();
    }
    match json(c, STATEMENTS).await {
        Ok(v) => v,
        Err(e) => {
            *note = Some(format!("can't read pg_stat_statements: {e:#}"));
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_between_samples() {
        let t0 = std::time::Instant::now();
        let a = Counters {
            commits: 100.0,
            blks_hit: 90.0,
            blks_read: 10.0,
            rows_written: 5.0,
            wal_bytes: Some(1000.0),
            started_at: 1,
            at: Some(t0),
            ..Counters::default()
        };
        let b = Counters {
            commits: 300.0,
            blks_hit: 180.0,
            blks_read: 10.0,
            rows_written: 25.0,
            wal_bytes: Some(21_000.0),
            started_at: 1,
            active: 3,
            max_connections: 100,
            at: Some(t0 + Duration::from_secs(10)),
            ..Counters::default()
        };
        let p = rates(&a, &b).unwrap();
        assert!((p.commits - 20.0).abs() < 1e-9);
        assert!((p.rows_written - 2.0).abs() < 1e-9);
        assert!((p.wal_bytes - 2000.0).abs() < 1e-9);
        assert_eq!(p.cache_hit, Some(1.0));
        assert_eq!((p.active, p.max_connections), (3, 100));

        // A restarted server starts its counters again: no point.
        let restarted = Counters { started_at: 2, ..b };
        assert!(rates(&a, &restarted).is_none());
    }
}
