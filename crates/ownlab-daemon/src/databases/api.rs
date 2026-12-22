//! The databases' REST API.

use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ownlab_api::api::{
    BackupTrigger, BackupView, DatabaseCredentials, DatabaseStats, DatabaseView, Origin,
    RestoreBackupRequest, RestoreReport, TrashedView,
};
use ownlab_api::name::Name;
use ownlab_api::resource::DatabaseSpec;
use serde::Deserialize;

use crate::api::routes::{Api, read, write};
use crate::api::{ApiError, ConflictError, NotFoundError, R, name};
use crate::daemon::Daemon;
use crate::store::{DatabaseRecord, Project};

type D = State<Arc<Daemon>>;

pub fn routes() -> Api {
    use Method as M;
    let p = "/v1/projects/{project}";
    let all = format!("{p}/databases");
    let one = format!("{all}/{{name}}");
    let backups = format!("{p}/backups");
    let api = Api::default()
        .route(
            M::GET,
            &all,
            read("list_databases", "Managed databases"),
            list,
        )
        .route(
            M::POST,
            &all,
            write("create_database", "Create a database"),
            create,
        )
        .route(
            M::GET,
            &one,
            read("get_database", "A database and its server's state"),
            show,
        )
        .route(
            M::PUT,
            &one,
            write("update_database", "Replace a database's spec"),
            update,
        )
        .route(
            M::DELETE,
            &one,
            write(
                "delete_database",
                "Delete a database; its data goes to the trash",
            ),
            remove,
        )
        .route(
            M::GET,
            &format!("{one}/credentials"),
            write("database_credentials", "The superuser's credentials"),
            credentials,
        )
        .route(
            M::GET,
            &format!("{one}/stats"),
            read("database_stats", "Live statistics of the server"),
            stats,
        )
        .route(
            M::GET,
            &format!("{one}/backups"),
            read("list_database_backups", "Backups of a database"),
            list_backups_of,
        )
        .route(
            M::POST,
            &format!("{one}/backups"),
            write("backup_database", "Take a backup now"),
            backup,
        )
        .route(
            M::POST,
            &format!("{one}/restore"),
            write(
                "restore_database",
                "Replace a database's data with a backup's",
            ),
            restore,
        );
    let one = format!("{backups}/{{id}}");
    api.route(M::GET, &backups, read("list_backups", "Backups of the project's databases"), list_backups)
        .route(M::GET, &one, read("get_backup", "A backup"), show_backup)
        .route(M::DELETE, &one, write("delete_backup", "Delete a backup"), delete_backup)
        // It holds the data itself, and the roles' password hashes.
        .route(
            M::GET,
            &format!("{one}/download"),
            write("download_backup", "A backup's dumps, as a tar archive").returns::<String>("application/x-tar"),
            download,
        )
}

fn load(d: &Daemon, project: &Name, db: &Name) -> R<(Arc<Project>, DatabaseRecord)> {
    let p = d.store.load_project(project)?;
    let rec = p
        .databases
        .get(db)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("database `{db}`")))?;
    Ok((p, rec))
}

async fn list(State(d): D, Path(project): Path<String>) -> R<Json<Vec<DatabaseView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    let backups = d.store.backups(&project)?;
    Ok(Json(
        p.databases
            .values()
            .map(|r| super::view(&d, &project, &p, r, &backups))
            .collect(),
    ))
}

async fn show(State(d): D, Path((project, db)): Path<(String, String)>) -> R<Json<DatabaseView>> {
    let (project, db) = (name(&project)?, name(&db)?);
    let (p, rec) = load(&d, &project, &db)?;
    let backups = d.store.backups(&project)?;
    Ok(Json(super::view(&d, &project, &p, &rec, &backups)))
}

/// Check a database spec on its own, as a manifest would.
fn check_spec(spec: &DatabaseSpec) -> R<()> {
    if let Some(b) = &spec.backup
        && let Err(e) = ownlab_sched::validate(&b.schedule, b.timezone.as_deref())
    {
        return Err(ApiError::bad(format!("backup schedule: {e:#}")));
    }
    Ok(())
}

async fn create(
    State(d): D,
    Path(project): Path<String>,
    Json(spec): Json<DatabaseSpec>,
) -> R<Json<DatabaseView>> {
    let project = name(&project)?;
    check_spec(&spec)?;
    let db = spec.name.clone();
    d.mutate(&project, |p| {
        if p.databases.contains_key(&spec.name) {
            anyhow::bail!(ConflictError(format!(
                "database `{}` already exists",
                spec.name
            )));
        }
        p.databases.insert(
            spec.name.clone(),
            DatabaseRecord {
                spec,
                origin: Origin::Cli,
                restoring: None,
            },
        );
        Ok(())
    })
    .await?;
    show(State(d), Path((project.to_string(), db.to_string()))).await
}

/// Replace a database's spec. Changes to its server's settings restart it;
/// a new backup schedule doesn't.
async fn update(
    State(d): D,
    Path((project, db)): Path<(String, String)>,
    Json(spec): Json<DatabaseSpec>,
) -> R<Json<DatabaseView>> {
    let (project, db) = (name(&project)?, name(&db)?);
    if spec.name != db {
        return Err(ApiError::bad("a database can't be renamed"));
    }
    check_spec(&spec)?;
    d.mutate(&project, |p| {
        let rec = p
            .databases
            .get_mut(&db)
            .ok_or_else(|| NotFoundError(format!("database `{db}`")))?;
        rec.spec = spec;
        rec.origin = Origin::Cli;
        Ok(())
    })
    .await?;
    show(State(d), Path((project.to_string(), db.to_string()))).await
}

/// Delete a database. Its data goes to the trash with its volume, and its
/// backups are kept.
async fn remove(State(d): D, Path((project, db)): Path<(String, String)>) -> R<Json<TrashedView>> {
    let (project, db) = (name(&project)?, name(&db)?);
    if let Some(what) = d.dbs.with(&project, &db, |s| s.busy) {
        return Err(ApiError::conflict(format!(
            "database `{db}` is busy with a {what}"
        )));
    }
    let (view, id) = {
        let _guard = d.write_lock.lock().await;
        let old = d.store.load_project(&project)?;
        let mut new = Project::clone(&old);
        if new.databases.remove(&db).is_none() {
            return Err(ApiError::not_found(format!("database `{db}`")));
        }
        // Its server goes with it; other workloads may use its secrets.
        new.workloads
            .retain(|_, w| w.database.as_ref() != Some(&db));
        let secrets: Vec<Name> = old.databases[&db].spec.secrets().collect();
        crate::api::refuse_if_used(&new, "database", &db, |w| {
            w.granted_secrets().any(|s| secrets.contains(s))
        })?;
        let id = crate::trash::take(&mut new, crate::trash::Kind::Volume, &db, Origin::Cli)?;
        let new = d.commit(&project, &old, new).await?;
        (
            crate::trash::view(&d, &project, &id, &new.trash[&id]).await,
            id,
        )
    };
    tracing::info!(%project, database = %db, trash = %id, "database deleted");
    Ok(Json(view))
}

async fn credentials(
    State(d): D,
    Path((project, db)): Path<(String, String)>,
) -> R<Json<DatabaseCredentials>> {
    let (project, db) = (name(&project)?, name(&db)?);
    let (_, rec) = load(&d, &project, &db)?;
    let spec = &rec.spec;
    let password = super::password(&d, &project, spec)?;
    let (Some(password_secret), Some(url_secret)) = (spec.password_secret(), spec.url_secret())
    else {
        return Err(ApiError::bad("database name too long"));
    };
    Ok(Json(DatabaseCredentials {
        user: spec.user().into(),
        url: super::url(&project, spec, &password),
        password,
        database: spec.database(),
        host: super::host(&project, spec),
        port: spec.engine.port(),
        password_secret,
        url_secret,
    }))
}

async fn stats(State(d): D, Path((project, db)): Path<(String, String)>) -> R<Json<DatabaseStats>> {
    let (project, db) = (name(&project)?, name(&db)?);
    let (_, rec) = load(&d, &project, &db)?;
    Ok(Json(super::stats::detail(&d, &project, &rec).await))
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct WaitParams {
    #[serde(default)]
    wait: bool,
}

/// Take a backup now.
async fn backup(
    State(d): D,
    Path((project, db)): Path<(String, String)>,
    Query(q): Query<WaitParams>,
) -> R<Json<BackupView>> {
    let (project, db) = (name(&project)?, name(&db)?);
    Ok(Json(
        super::backup::start(&d, &project, &db, BackupTrigger::Manual, q.wait).await?,
    ))
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RestoreParams {
    /// Don't back up the current data first.
    #[serde(default)]
    skip_backup: bool,
}

async fn restore(
    State(d): D,
    Path((project, db)): Path<(String, String)>,
    Query(q): Query<RestoreParams>,
    Json(req): Json<RestoreBackupRequest>,
) -> R<Json<RestoreReport>> {
    let (project, db) = (name(&project)?, name(&db)?);
    Ok(Json(
        super::backup::restore(&d, &project, &db, &req.backup, q.skip_backup).await?,
    ))
}

/// Newest first.
fn sorted(mut v: Vec<BackupView>) -> Vec<BackupView> {
    v.sort_by(|a, b| b.started_at.cmp(&a.started_at).then(b.id.cmp(&a.id)));
    v
}

async fn list_backups(State(d): D, Path(project): Path<String>) -> R<Json<Vec<BackupView>>> {
    let project = name(&project)?;
    Ok(Json(sorted(d.store.backups(&project)?)))
}

async fn list_backups_of(
    State(d): D,
    Path((project, db)): Path<(String, String)>,
) -> R<Json<Vec<BackupView>>> {
    let (project, db) = (name(&project)?, name(&db)?);
    Ok(Json(sorted(
        d.store
            .backups(&project)?
            .into_iter()
            .filter(|b| b.database == db)
            .collect(),
    )))
}

async fn show_backup(
    State(d): D,
    Path((project, id)): Path<(String, String)>,
) -> R<Json<BackupView>> {
    let project = name(&project)?;
    Ok(Json(super::backup::find(&d, &project, &id)?))
}

async fn delete_backup(State(d): D, Path((project, id)): Path<(String, String)>) -> R<StatusCode> {
    let project = name(&project)?;
    super::backup::delete(&d, &project, &id)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn download(State(d): D, Path((project, id)): Path<(String, String)>) -> R<Response> {
    let project = name(&project)?;
    let b = super::backup::find(&d, &project, &id)?;
    let stream = super::backup::archive(&d, &project, &id)?;
    let file = format!("{}-{id}.tar", b.database);
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-tar".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{file}\""),
            ),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}
