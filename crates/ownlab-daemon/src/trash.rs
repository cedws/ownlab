//! Soft deletion of volumes and buckets.
//!
//! Deleting a volume or bucket, by hand or with `ownlab apply --prune`, never
//! deletes its data: the resource leaves the project's desired state and
//! goes to the project's trash, its data moves aside, and the name is free
//! again. A trash entry is either restored (under its own or another name)
//! or purged, which is the only way data is deleted, and always a request
//! of its own.
//!
//! The record changes first, then the data moves, both under the store's
//! write lock. A crash between the two leaves a trash entry whose data is
//! still where a live resource's would be; [`recover`] finishes the move at
//! the next start, before anything can attach it.

use std::sync::Arc;

use anyhow::{Context, Result};
use ownlab_api::api::{Origin, TrashedResource, TrashedView};
use ownlab_api::name::Name;
use time::OffsetDateTime;

use crate::api::{ConflictError, NotFoundError};
use crate::daemon::Daemon;
use crate::store::{BucketRecord, DatabaseRecord, Project, TrashRecord, VolumeRecord};

/// Volume or bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Volume,
    Bucket,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Volume => "volume",
            Self::Bucket => "bucket",
        }
    }
}

/// A trash id unused in `p`.
fn new_id(p: &Project) -> String {
    loop {
        let id = crate::daemon::random_suffix();
        if !p.trash.contains_key(&id) {
            return id;
        }
    }
}

/// Move a live volume or bucket of `p` to its trash (the record only;
/// [`Daemon::commit`] moves the data). Returns the trash id.
pub fn take(p: &mut Project, kind: Kind, name: &Name, by: Origin) -> Result<String> {
    let resource = match kind {
        Kind::Volume => p
            .volumes
            .remove(name)
            .map(|r| TrashedResource::Volume(r.spec)),
        Kind::Bucket => p
            .buckets
            .remove(name)
            .map(|r| TrashedResource::Bucket(r.spec)),
    }
    .ok_or_else(|| NotFoundError(format!("{} `{name}`", kind.as_str())))?;
    Ok(put(p, resource, by))
}

/// Send the volumes and buckets of `old` that `new` no longer has to
/// `new`'s trash (`ownlab apply --prune`).
pub fn take_removed(old: &Project, new: &mut Project, by: Origin) {
    let removed = old
        .volumes
        .iter()
        .filter(|(n, _)| !new.volumes.contains_key(*n))
        .map(|(_, r)| TrashedResource::Volume(r.spec.clone()))
        .chain(
            old.buckets
                .iter()
                .filter(|(n, _)| !new.buckets.contains_key(*n))
                .map(|(_, r)| TrashedResource::Bucket(r.spec.clone())),
        );
    for resource in removed.collect::<Vec<_>>() {
        put(new, resource, by);
    }
}

/// Add an entry to `p`'s trash. Returns its id.
fn put(p: &mut Project, resource: TrashedResource, by: Origin) -> String {
    let id = new_id(p);
    p.trash.insert(
        id.clone(),
        TrashRecord {
            resource,
            deleted_at: OffsetDateTime::now_utc(),
            deleted_by: by,
        },
    );
    id
}

/// Move a just-trashed resource's data into the trash.
pub async fn move_data(d: &Daemon, project: &Name, id: &str, rec: &TrashRecord) -> Result<()> {
    let p = project.as_str();
    match &rec.resource {
        TrashedResource::Volume(v) => match d.volumes_on(v.drive.as_ref()) {
            Ok(volumes) => volumes.trash(p, v.name.as_str(), id).await,
            // `recover` does it once the drive is back, which takes a
            // restart. Until then no volume of that name can be made there.
            Err(e) => {
                tracing::warn!(%project, %id, "leaving the data of volume `{}` where it is: {e:#}", v.name);
                Ok(())
            }
        },
        TrashedResource::Bucket(b) => d.objects.trash_bucket(p, b.name.as_str(), id).await,
    }
    .with_context(|| {
        format!(
            "{} `{}` is in the trash, but its data couldn't be moved there (the daemon \
             retries when it restarts)",
            rec.resource.kind(),
            rec.resource.name()
        )
    })
}

/// Soft-delete a volume or bucket: `check` runs on the project first and
/// refuses if it is still in use.
pub async fn delete(
    d: &Arc<Daemon>,
    project: &Name,
    kind: Kind,
    name: &Name,
    check: impl FnOnce(&Project) -> Result<()>,
) -> Result<TrashedView> {
    let guard = d.write_lock.lock().await;
    let old = d.store.load_project(project)?;
    let mut new = Project::clone(&old);
    check(&new)?;
    let id = take(&mut new, kind, name, Origin::Cli)?;
    let new = d.commit(project, &old, new).await?;
    drop(guard);
    Ok(view(d, project, &id, &new.trash[&id]).await)
}

/// The data a database restore replaces comes back if it fails.
fn refuse_if_restoring(p: &Project, id: &str) -> Result<()> {
    let restoring = |r: &&DatabaseRecord| r.restoring.as_deref() == Some(id);
    if let Some(db) = p.databases.values().find(restoring) {
        anyhow::bail!(ConflictError(format!(
            "`{id}` is the previous data of database `{}`, which is being restored",
            db.spec.name
        )));
    }
    Ok(())
}

/// Bring a trash entry back as a live resource named `as_name` (by default
/// its own name).
pub async fn restore(
    d: &Arc<Daemon>,
    project: &Name,
    id: &str,
    as_name: Option<Name>,
) -> Result<(&'static str, Name)> {
    let _guard = d.write_lock.lock().await;
    let old = d.store.load_project(project)?;
    let rec = old
        .trash
        .get(id)
        .ok_or_else(|| NotFoundError(format!("trash entry `{id}`")))?
        .clone();
    refuse_if_restoring(&old, id)?;
    let name = as_name.unwrap_or_else(|| rec.resource.name().clone());
    let kind = rec.resource.kind();
    let mut new = Project::clone(&old);
    new.trash.remove(id);
    let taken = match &rec.resource {
        TrashedResource::Volume(_) => new.volumes.contains_key(&name),
        TrashedResource::Bucket(_) => new.buckets.contains_key(&name),
    };
    if taken {
        anyhow::bail!(ConflictError(format!(
            "{kind} `{name}` already exists; restore under another name"
        )));
    }
    match rec.resource.clone() {
        TrashedResource::Volume(mut spec) => {
            spec.name = name.clone();
            new.volumes.insert(
                name.clone(),
                VolumeRecord {
                    spec,
                    origin: Origin::Cli,
                    database: None,
                },
            );
        }
        TrashedResource::Bucket(mut spec) => {
            spec.name = name.clone();
            new.buckets.insert(
                name.clone(),
                BucketRecord {
                    spec,
                    origin: Origin::Cli,
                },
            );
        }
    }

    // Data first: if the record can't be saved, the data goes back.
    let p = project.as_str();
    match &rec.resource {
        TrashedResource::Volume(v) => match d.volumes_on(v.drive.as_ref()) {
            Ok(volumes) => volumes.restore(p, id, name.as_str()).await,
            Err(e) => Err(e),
        },
        TrashedResource::Bucket(_) => d.objects.restore_bucket(p, id, name.as_str()).await,
    }
    .with_context(|| format!("restoring the data of {kind} `{name}`"))?;
    if let Err(e) = d.commit(project, &old, new).await {
        let back = match &rec.resource {
            TrashedResource::Volume(v) => match d.volumes_on(v.drive.as_ref()) {
                Ok(volumes) => volumes.trash(p, name.as_str(), id).await,
                Err(e) => Err(e),
            },
            TrashedResource::Bucket(_) => d.objects.trash_bucket(p, name.as_str(), id).await,
        };
        if let Err(back) = back {
            tracing::error!(%project, %id, "moving restored data back to the trash: {back:#}");
        }
        return Err(e);
    }
    Ok((kind, name))
}

/// Delete a trash entry and its data for good.
pub async fn purge(d: &Arc<Daemon>, project: &Name, id: &str) -> Result<TrashRecord> {
    let _guard = d.write_lock.lock().await;
    let old = d.store.load_project(project)?;
    let rec = old
        .trash
        .get(id)
        .ok_or_else(|| NotFoundError(format!("trash entry `{id}`")))?
        .clone();
    refuse_if_restoring(&old, id)?;
    // Data first: a crash in between leaves an entry without data, which
    // purging again clears, rather than data nothing refers to.
    let p = project.as_str();
    match &rec.resource {
        TrashedResource::Volume(v) => match d.volumes_on(v.drive.as_ref()) {
            Ok(volumes) => volumes.purge(p, id).await,
            // It is gone with its drive.
            Err(_)
                if v.drive
                    .as_ref()
                    .is_some_and(|d| !crate::drives::is_known(d)) =>
            {
                Ok(())
            }
            Err(e) => Err(anyhow::anyhow!(ConflictError(format!("{e:#}")))),
        },
        TrashedResource::Bucket(_) => d.objects.purge_bucket(p, id).await,
    }?;
    let mut new = Project::clone(&old);
    new.trash.remove(id);
    d.commit(project, &old, new).await?;
    tracing::info!(
        %project,
        %id,
        "purged {} `{}`",
        rec.resource.kind(),
        rec.resource.name()
    );
    Ok(rec)
}

pub async fn view(d: &Daemon, project: &Name, id: &str, rec: &TrashRecord) -> TrashedView {
    let bytes = match &rec.resource {
        TrashedResource::Volume(v) => d
            .volumes_on(v.drive.as_ref())
            .map_or(0, |volumes| volumes.trash_usage(project.as_str(), id)),
        TrashedResource::Bucket(_) => d.objects.trash_usage(project.as_str(), id).await.1,
    };
    TrashedView {
        project: project.clone(),
        id: id.to_owned(),
        resource: rec.resource.clone(),
        deleted_at: rec.deleted_at,
        deleted_by: rec.deleted_by,
        bytes,
    }
}

/// Finish moves into the trash that a crash cut short: data of a trash
/// entry still at the live location, with no live resource of that name to
/// own it, belongs in the trash. Runs before any instance starts.
pub async fn recover(d: &Daemon) {
    for (project, p) in d.store.all().unwrap_or_default() {
        for (id, rec) in &p.trash {
            let name = rec.resource.name();
            let ps = project.as_str();
            let stranded = match &rec.resource {
                TrashedResource::Volume(v) => {
                    d.volumes_on(v.drive.as_ref()).is_ok_and(|volumes| {
                        // One of the same name may be on another drive.
                        p.volumes
                            .get(name)
                            .is_none_or(|live| live.spec.drive != v.drive)
                            && !volumes.trash_path(ps, id).exists()
                            && volumes.exists(ps, name.as_str())
                    })
                }
                TrashedResource::Bucket(_) => {
                    !p.buckets.contains_key(name)
                        && !d.objects.trashed_exists(ps, id).await
                        && d.objects.bucket_exists(ps, name.as_str()).await
                }
            };
            if !stranded {
                continue;
            }
            tracing::info!(%project, %id, "moving the data of trashed {} `{name}` to the trash", rec.resource.kind());
            if let Err(e) = move_data(d, &project, id, rec).await {
                tracing::error!(%project, %id, "{e:#}");
            }
        }
    }
}
