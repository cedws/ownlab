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
//! write lock. Until it has, the entry says in whose place its data is
//! ([`TrashRecord::at`]): a crash between the two, or a failure to move it,
//! leaves it there, and nothing else gets that place before it is moved after
//! all. That is tried when something needs the place, and by [`recover`] at
//! the next start, before anything can attach it. Restoring says the same in
//! advance, so that a crash takes the data back to the trash.

use std::sync::Arc;

use anyhow::{Context, Result};
use ownlab_api::api::{Origin, TrashedResource, TrashedView};
use ownlab_api::name::Name;
use time::OffsetDateTime;

use crate::api::{ConflictError, NotFoundError};
use crate::daemon::Daemon;
use crate::store::{BucketRecord, DatabaseRecord, Project, SavedVolume, TrashRecord, VolumeRecord};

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
    let (resource, from) = match kind {
        Kind::Volume => p
            .volumes
            .remove(name)
            .map(|r| (TrashedResource::Volume(r.spec), r.from)),
        Kind::Bucket => p
            .buckets
            .remove(name)
            .map(|r| (TrashedResource::Bucket(r.spec), None)),
    }
    .ok_or_else(|| NotFoundError(format!("{} `{name}`", kind.as_str())))?;
    Ok(put(p, resource, from, by))
}

/// Send the volumes and buckets of `old` that `new` no longer has to
/// `new`'s trash (`ownlab apply --prune`). A volume that became a database's,
/// or was one's, is another one of the same name.
pub fn take_removed(old: &Project, new: &mut Project, by: Origin) {
    let removed = old
        .volumes
        .iter()
        .filter(|(n, r)| {
            let now = new.volumes.get(*n);
            now.is_none_or(|now| now.database != r.database)
        })
        .map(|(_, r)| (TrashedResource::Volume(r.spec.clone()), r.from.clone()))
        .chain(
            old.buckets
                .iter()
                .filter(|(n, _)| !new.buckets.contains_key(*n))
                .map(|(_, r)| (TrashedResource::Bucket(r.spec.clone()), None)),
        );
    for (resource, from) in removed.collect::<Vec<_>>() {
        put(new, resource, from, by);
    }
}

/// Add an entry to `p`'s trash. Returns its id.
fn put(
    p: &mut Project,
    resource: TrashedResource,
    from: Option<SavedVolume>,
    by: Origin,
) -> String {
    let id = new_id(p);
    let resource_name = resource.name().clone();
    p.trash.insert(
        id.clone(),
        TrashRecord {
            resource,
            deleted_at: OffsetDateTime::now_utc(),
            deleted_by: by,
            at: Some(resource_name),
            from,
        },
    );
    id
}

/// Where the data of a live volume (by its drive) or bucket is.
#[derive(Debug, PartialEq, Eq)]
enum Place<'a> {
    Volume(Option<&'a Name>, &'a Name),
    Bucket(&'a Name),
}

impl<'a> Place<'a> {
    fn of(resource: &'a TrashedResource, name: &'a Name) -> Self {
        match resource {
            TrashedResource::Volume(v) => Self::Volume(v.drive.as_ref(), name),
            TrashedResource::Bucket(_) => Self::Bucket(name),
        }
    }

    /// The place an entry's data still has, or may have.
    fn held_by(rec: &'a TrashRecord) -> Option<Self> {
        Some(Self::of(&rec.resource, rec.at.as_ref()?))
    }
}

/// Move an entry's data into the trash, from where [`TrashRecord::at`] says.
/// It may be there already.
async fn move_data(d: &Daemon, project: &Name, id: &str, rec: &TrashRecord) -> Result<()> {
    let Some(at) = &rec.at else {
        return Ok(());
    };
    let p = project.as_str();
    match &rec.resource {
        TrashedResource::Volume(v) => match d.volumes_on(v.drive.as_ref()) {
            Ok(volumes) => volumes.trash(p, at.as_str(), id).await,
            Err(e) => Err(e),
        },
        TrashedResource::Bucket(_) => d.objects.trash_bucket(p, at.as_str(), id).await,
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

/// Move what is in one of `places` to the trash after all. Fails if it can't
/// be. The caller saves `p`.
async fn make_way(
    d: &Daemon,
    project: &Name,
    p: &mut Project,
    places: impl Fn(&Place) -> bool,
) -> Result<()> {
    for (id, rec) in &mut p.trash {
        if Place::held_by(rec).is_some_and(|at| places(&at)) {
            move_data(d, project, id, rec).await?;
            rec.at = None;
        }
    }
    Ok(())
}

/// Before `old` becomes `new`: what is added gets a place without anything
/// from before in it, and what is deleted has its place to itself.
pub async fn make_way_for(
    d: &Daemon,
    project: &Name,
    old: &Project,
    new: &mut Project,
) -> Result<()> {
    let volumes = new.volumes.iter();
    let volumes = volumes.filter(|(n, _)| !old.volumes.contains_key(*n));
    let volumes: Vec<_> = volumes
        .map(|(n, v)| (n.clone(), v.spec.drive.clone()))
        .collect();
    let buckets = new.buckets.keys();
    let buckets: Vec<Name> = buckets
        .filter(|n| !old.buckets.contains_key(*n))
        .cloned()
        .collect();
    let (before, added): (Vec<_>, Vec<_>) = std::mem::take(&mut new.trash)
        .into_iter()
        .partition(|(id, _)| old.trash.contains_key(id));
    new.trash = before.into_iter().collect();
    let done = make_way(d, project, new, |at| {
        added
            .iter()
            .any(|(_, r)| Place::held_by(r).as_ref() == Some(at))
            || match at {
                Place::Volume(drive, name) => volumes
                    .iter()
                    .any(|(n, on)| n == *name && on.as_ref() == *drive),
                Place::Bucket(name) => buckets.contains(name),
            }
    })
    .await;
    new.trash.extend(added);
    done
}

/// After `old` became `new`: move the data of what was deleted.
pub async fn move_new(d: &Daemon, project: &Name, old: &Project, new: &mut Project) -> Result<()> {
    let saved = Project::clone(new);
    let mut result = Ok(());
    for (id, rec) in &mut new.trash {
        if old.trash.contains_key(id) {
            continue;
        }
        if matches!(rec.resource, TrashedResource::Volume(_)) {
            // Its instances go on writing to it until they have stopped.
            for i in d.rt().instances.values_mut() {
                if i.live()
                    && i.status.project == *project
                    && i.volumes.contains(rec.resource.name())
                {
                    i.trashed.push(id.clone());
                }
            }
        }
        match move_data(d, project, id, rec).await {
            Ok(()) => rec.at = None,
            Err(e) => result = result.and(Err(e)),
        }
    }
    if *new != saved {
        d.store.save_project(project, &saved, new)?;
    }
    result
}

/// The project, once nothing deleted is in the place of its volume `name`.
/// The caller holds `write_lock`.
pub async fn out_of_the_way(d: &Daemon, project: &Name, name: &Name) -> Result<Arc<Project>> {
    let old = d.store.load_project(project)?;
    let Some(volume) = old.volumes.get(name) else {
        return Ok(old);
    };
    let place = Place::Volume(volume.spec.drive.as_ref(), name);
    let mut new = Project::clone(&old);
    make_way(d, project, &mut new, |at| *at == place).await?;
    if new != *old {
        d.store.save_project(project, &old, &new)?;
    }
    Ok(Arc::new(new))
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
    let taken = match &rec.resource {
        TrashedResource::Volume(_) => old.volumes.contains_key(&name),
        TrashedResource::Bucket(_) => old.buckets.contains_key(&name),
    };
    if taken {
        anyhow::bail!(ConflictError(format!(
            "{kind} `{name}` already exists; restore under another name"
        )));
    }
    // An instance of the same volume waits for the one before to let go of
    // it, but that goes by its name.
    let writing = d
        .rt()
        .instances
        .values()
        .find(|i| i.live() && i.trashed.iter().any(|t| t == id) && !i.volumes.contains(&name))
        .map(|i| i.status.name.clone());
    if let Some(instance) = writing {
        anyhow::bail!(ConflictError(format!(
            "{instance} still uses this volume, and is stopping; try again shortly, or \
             restore it as `{}`",
            rec.resource.name()
        )));
    }

    if let TrashedResource::Volume(v) = &rec.resource {
        // It may be written to again, up to its size.
        let kept = d
            .volumes_on(v.drive.as_ref())?
            .trash_usage(project.as_str(), id);
        crate::quota::check_more(d, project, v.size.as_u64().saturating_sub(kept)).await?;
    }

    // Its data will be in the place of `name`: unless the rest gets done, too,
    // it goes back from there.
    let mut marked = Project::clone(&old);
    let target = Place::of(&rec.resource, &name);
    make_way(d, project, &mut marked, |at| *at == target).await?;
    if let Some(r) = marked.trash.get_mut(id) {
        move_data(d, project, id, r).await?;
        r.at = Some(name.clone());
    }
    d.store.save_project(project, &old, &marked)?;
    let mut new = Project::clone(&marked);
    new.trash.remove(id);
    match rec.resource.clone() {
        TrashedResource::Volume(mut spec) => {
            spec.name = name.clone();
            new.volumes.insert(
                name.clone(),
                VolumeRecord {
                    spec,
                    origin: Origin::Cli,
                    database: None,
                    from: rec.from.clone(),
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

    let done = async {
        let p = project.as_str();
        match &rec.resource {
            TrashedResource::Volume(v) => match d.volumes_on(v.drive.as_ref()) {
                Ok(volumes) => volumes.restore(p, id, name.as_str()).await,
                Err(e) => Err(e),
            },
            TrashedResource::Bucket(_) => d.objects.restore_bucket(p, id, name.as_str()).await,
        }
        .with_context(|| format!("restoring the data of {kind} `{name}`"))?;
        d.commit(project, &marked, new).await.map(drop)
    }
    .await;
    if let Err(e) = done {
        let mut undone = Project::clone(&marked);
        let undo = make_way(d, project, &mut undone, |at| *at == target).await;
        if let Err(back) = undo.and_then(|()| d.store.save_project(project, &marked, &undone)) {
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
    let p = project.as_str();
    let volumes = match &rec.resource {
        TrashedResource::Volume(v) => match d.volumes_on(v.drive.as_ref()) {
            Ok(volumes) => Some(volumes),
            Err(e) => {
                let known = v.drive.as_ref().is_none_or(crate::drives::is_known);
                anyhow::ensure!(!known, ConflictError(format!("{e:#}")));
                // It is gone with its drive.
                None
            }
        },
        TrashedResource::Bucket(_) => None,
    };
    let is_bucket = matches!(rec.resource, TrashedResource::Bucket(_));
    let mut settled = Project::clone(&old);
    if (volumes.is_some() || is_bucket)
        && let Some(r) = settled.trash.get_mut(id)
    {
        move_data(d, project, id, r).await?;
        r.at = None;
        d.store.save_project(project, &old, &settled)?;
    }
    // Data first: a crash in between leaves an entry without data, which
    // purging again clears, rather than data nothing refers to.
    if let Some(volumes) = volumes {
        volumes.purge(p, id).await?;
    } else if is_bucket {
        d.objects.purge_bucket(p, id).await?;
    }
    let mut new = Project::clone(&settled);
    new.trash.remove(id);
    d.commit(project, &settled, new).await?;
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

/// Finish moves into the trash that a crash cut short, or that failed. Runs
/// before any instance starts.
pub async fn recover(d: &Daemon) {
    for (project, old) in d.store.all().unwrap_or_default() {
        let mut new = Project::clone(&old);
        for (id, rec) in &mut new.trash {
            if rec.at.is_none() && stranded(d, &project, &old, id, rec).await {
                rec.at = Some(rec.resource.name().clone());
            }
            let Some(at) = &rec.at else {
                continue;
            };
            tracing::info!(%project, %id, "moving the data of trashed {} `{at}` to the trash", rec.resource.kind());
            match move_data(d, &project, id, rec).await {
                Ok(()) => rec.at = None,
                Err(e) => tracing::error!(%project, %id, "{e:#}"),
            }
        }
        if new != *old
            && let Err(e) = d.store.save_project(&project, &old, &new)
        {
            tracing::error!(%project, "{e:#}");
        }
    }
}

/// Whether the data of an entry from before there was [`TrashRecord::at`] is
/// still in its old place: there is some, and no live resource of that name
/// to own it.
async fn stranded(d: &Daemon, project: &Name, p: &Project, id: &str, rec: &TrashRecord) -> bool {
    let (name, project) = (rec.resource.name(), project.as_str());
    // What is there may be another entry's.
    let place = Place::of(&rec.resource, name);
    let mut held = p.trash.values().filter_map(Place::held_by);
    if held.any(|at| at == place) {
        return false;
    }
    match &rec.resource {
        TrashedResource::Volume(v) => {
            // One of the same name may be on another drive.
            let live = p.volumes.get(name);
            live.is_none_or(|live| live.spec.drive != v.drive)
                && match d.volumes_on(v.drive.as_ref()) {
                    Ok(volumes) => {
                        !volumes.trash_path(project, id).exists()
                            && volumes.exists(project, name.as_str())
                    }
                    // It may be, if the drive is connected again.
                    Err(_) => v.drive.as_ref().is_some_and(crate::drives::is_known),
                }
        }
        TrashedResource::Bucket(_) => {
            !p.buckets.contains_key(name)
                && !d.objects.trashed_exists(project, id).await
                && d.objects.bucket_exists(project, name.as_str()).await
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use ownlab_api::resource::{BucketSpec, VolumeSpec};

    use super::*;

    /// A place as the test vectors have it: `v:<volume>` or `b:<bucket>`.
    fn resource(place: &str) -> TrashedResource {
        let (kind, name) = place.split_once(':').unwrap();
        let name: Name = name.parse().unwrap();
        if kind == "v" {
            let spec = serde_json::json!({ "name": name, "size": "16Mi" });
            TrashedResource::Volume(serde_json::from_value::<VolumeSpec>(spec).unwrap())
        } else {
            let spec = serde_json::json!({ "name": name });
            TrashedResource::Bucket(serde_json::from_value::<BucketSpec>(spec).unwrap())
        }
    }

    fn insert(p: &mut Project, place: &str) {
        let origin = Origin::Cli;
        match resource(place) {
            TrashedResource::Volume(spec) => {
                let (name, database) = (spec.name.clone(), None);
                let rec = VolumeRecord {
                    spec,
                    origin,
                    database,
                    from: None,
                };
                assert!(p.volumes.insert(name, rec).is_none());
            }
            TrashedResource::Bucket(spec) => {
                let rec = BucketRecord { spec, origin };
                assert!(p.buckets.insert(rec.spec.name.clone(), rec).is_none());
            }
        }
    }

    struct World {
        d: Arc<Daemon>,
        project: Name,
        /// The ids of the entries that the vectors have numbers for.
        ids: std::collections::BTreeMap<String, String>,
        _dir: tempfile::TempDir,
    }

    impl World {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let d = crate::inner::test_daemon(dir.path());
            Self {
                d,
                project: "p".parse().unwrap(),
                ids: std::collections::BTreeMap::new(),
                _dir: dir,
            }
        }

        fn load(&self) -> Arc<Project> {
            self.d.store.load_project(&self.project).unwrap()
        }

        /// The file that says what is in the volume or bucket at `place`.
        fn file(&self, place: &str) -> PathBuf {
            let (kind, name) = place.split_once(':').unwrap();
            if kind == "v" {
                self.d.own_volumes.path("p", name)
            } else {
                self.d.cfg.buckets_dir().join("p").join(name).join("is")
            }
        }

        fn trash_file(&self, kind: &str, id: &str) -> PathBuf {
            if kind == "v" {
                self.d.own_volumes.trash_path("p", id)
            } else {
                self.d
                    .cfg
                    .buckets_dir()
                    .join(".trash/p")
                    .join(id)
                    .join("is")
            }
        }

        fn write(file: PathBuf, data: &str) {
            if data != "-" {
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, data).unwrap();
            }
        }

        /// `<live>;<entries>`, as in the vectors: `<place>=<data>` for each
        /// place, live or not, and `<entry>/<name>/<at>/<data>`.
        fn state(&self) -> String {
            let read = |f: PathBuf| std::fs::read_to_string(f).unwrap_or_else(|_| "-".into());
            let p = self.load();
            let places = ["v:a", "v:b", "b:a", "b:b"].map(|place| {
                let (kind, name) = place.split_once(':').unwrap();
                let live = if kind == "v" {
                    p.volumes.keys().any(|n| n.as_str() == name)
                } else {
                    p.buckets.keys().any(|n| n.as_str() == name)
                };
                let live = if live { "live" } else { "none" };
                format!("{place}={live}={}", read(self.file(place)))
            });
            let entries = self.ids.iter().filter_map(|(n, id)| {
                let rec = p.trash.get(id)?;
                let kind = &rec.resource.kind()[..1];
                let at = rec.at.as_ref();
                let at = at.map_or_else(|| "-".into(), |at| format!("{kind}:{at}"));
                let data = read(self.trash_file(kind, id));
                Some(format!("{n}/{kind}:{}/{at}/{data}", rec.resource.name()))
            });
            let entries: Vec<String> = entries.collect();
            assert_eq!(entries.len(), p.trash.len());
            format!("{} {}", places.join(","), entries.join(","))
        }

        /// What a daemon that was stopped half-way leaves.
        fn set(&mut self, places: &str, entries: &str) {
            for dir in [self.d.cfg.volumes_dir(), self.d.cfg.buckets_dir()] {
                for e in std::fs::read_dir(dir).unwrap() {
                    std::fs::remove_dir_all(e.unwrap().path()).unwrap();
                }
            }
            let old = self.load();
            let mut new = Project::default();
            for place in places.split(',') {
                let w: Vec<&str> = place.split('=').collect();
                if w[1] == "live" {
                    insert(&mut new, w[0]);
                }
                Self::write(self.file(w[0]), w[2]);
            }
            self.ids.clear();
            for entry in entries.split(',').filter(|e| !e.is_empty()) {
                let w: Vec<&str> = entry.split('/').collect();
                let id = format!("t{}", w[0]);
                let rec = TrashRecord {
                    resource: resource(w[1]),
                    deleted_at: OffsetDateTime::UNIX_EPOCH,
                    deleted_by: Origin::Cli,
                    at: w[2].split_once(':').map(|(_, n)| n.parse().unwrap()),
                    from: None,
                };
                Self::write(self.trash_file(&w[1][..1], &id), w[3]);
                new.trash.insert(id.clone(), rec);
                self.ids.insert(w[0].to_owned(), id);
            }
            self.d
                .store
                .save_project(&self.project, &old, &new)
                .unwrap();
        }
    }

    /// Whose data is whose, without the entries' ids.
    fn owned(w: &World) -> Vec<String> {
        let p = w.load();
        assert!(p.trash.values().all(|r| r.at.is_none()));
        let read = |f: PathBuf| std::fs::read_to_string(f).unwrap_or_else(|_| "-".into());
        let volumes = p.volumes.keys().map(|n| format!("v:{n}"));
        let live = volumes.chain(p.buckets.keys().map(|n| format!("b:{n}")));
        let live = live.map(|place| format!("{place}={}", read(w.file(&place))));
        let trash = p.trash.iter().map(|(id, r)| {
            let kind = &r.resource.kind()[..1];
            format!("trash={}", read(w.trash_file(kind, id)))
        });
        live.chain(trash).collect()
    }

    fn runtime() -> tokio::runtime::Runtime {
        let mut rt = tokio::runtime::Builder::new_current_thread();
        rt.enable_all().build().unwrap()
    }

    /// Stops requests at each point where they wait for something, as when
    /// the daemon is killed.
    #[test]
    fn requests_that_are_cut_short_lose_nothing() {
        for op in ["delete", "replace", "restore", "purge"] {
            for kind in ["v", "b"] {
                if (op, kind) == ("replace", "b") {
                    continue;
                }
                let (place, other) = (format!("{kind}:a"), format!("{kind}:b"));
                let mut seen = std::collections::BTreeSet::new();
                for stop in 0.. {
                    // As many of its files as were begun are done with before
                    // the runtime is gone.
                    let rt = runtime();
                    let mut w = rt.block_on(async { World::new() });
                    let trashed = matches!(op, "restore" | "purge");
                    if trashed {
                        w.set(&format!("{other}=live=2"), &format!("1/{place}/-/1"));
                    } else {
                        w.set(&format!("{place}=live=1,{other}=live=2"), "");
                    }
                    let (d, project) = (w.d.clone(), w.project.clone());
                    let name: Name = "a".parse().unwrap();
                    let to: Name = "c".parse().unwrap();
                    let volume = if kind == "v" {
                        Kind::Volume
                    } else {
                        Kind::Bucket
                    };
                    let request = async {
                        match op {
                            "restore" => {
                                restore(&d, &project, "t1", Some(to)).await.unwrap();
                            }
                            "purge" => {
                                purge(&d, &project, "t1").await.unwrap();
                            }
                            _ => {
                                let done = d.mutate(&project, |p| {
                                    take(p, volume, &name, Origin::Cli)?;
                                    if op == "replace" {
                                        insert(p, &place);
                                    }
                                    Ok(())
                                });
                                done.await.unwrap();
                            }
                        }
                    };
                    let done = rt.block_on(async {
                        let mut request = std::pin::pin!(request);
                        let mut polls = 0;
                        std::future::poll_fn(|cx| {
                            if request.as_mut().poll(cx).is_ready() {
                                return std::task::Poll::Ready(true);
                            }
                            polls += 1;
                            if polls > stop {
                                return std::task::Poll::Ready(false);
                            }
                            std::task::Poll::Pending
                        })
                        .await
                    });
                    drop(rt);

                    runtime().block_on(recover(&d));
                    seen.insert(owned(&w));
                    if done {
                        break;
                    }
                }
                let (a, b) = (format!("{place}=1"), format!("{other}=2"));
                let (new, renamed) = (format!("{place}=-"), format!("{kind}:c=1"));
                let trash = "trash=1".to_owned();
                let (before, after) = match op {
                    "delete" => (vec![a, b.clone()], vec![b, trash]),
                    "replace" => (vec![a, b.clone()], vec![new, b, trash]),
                    "restore" => (vec![b.clone(), trash], vec![b, renamed]),
                    // The data goes before the entry.
                    _ => {
                        seen.remove(&vec![b.clone(), "trash=-".to_owned()]);
                        (vec![b.clone(), trash], vec![b])
                    }
                };
                assert!(seen.remove(&after), "{op} {kind}");
                seen.remove(&before);
                assert!(seen.is_empty(), "{op} {kind}: {seen:?}");
            }
        }
    }

    /// A database that is started while it is being stopped for a restore is
    /// stopped again before its volume is replaced.
    #[tokio::test]
    async fn a_database_stays_stopped_while_its_volume_is_replaced() {
        let w = World::new();
        let (d, project) = (w.d.clone(), w.project.clone());
        let db: Name = "a".parse().unwrap();
        let spec = serde_json::json!({ "name": db, "engine": "postgres" });
        let rec = serde_json::json!({ "spec": spec, "origin": Origin::Cli });
        let rec: DatabaseRecord = serde_json::from_value(rec).unwrap();
        let set = async |stopped: bool| {
            let done = d.mutate(&project, |p| {
                p.databases.entry(db.clone()).or_insert(rec.clone());
                if let Some(w) = p.workloads.get_mut(&db) {
                    w.stopped = stopped;
                }
                Ok(())
            });
            done.await.unwrap();
        };
        set(false).await;
        let is_stopped = || w.load().workloads[&db].stopped;

        // Whoever waits for the lock gets it in turn: first the one who
        // stops it, and then the one who starts it.
        let first = d.write_lock.lock().await;
        let restore = async {
            let guard = crate::databases::backup::stopped(&d, &project, &db).await;
            assert!(is_stopped());
            drop(guard.unwrap());
        };
        let start = async {
            tokio::task::yield_now().await;
            set(false).await;
        };
        let release = async {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            drop(first);
        };
        tokio::join!(restore, start, release);
        assert!(is_stopped(), "it was started first");
    }

    /// Wherever undoing a restore was cut short, it is done in the end, and
    /// what the database had before isn't lost.
    #[tokio::test]
    async fn a_database_gets_its_previous_data_back() {
        for stopped_at in ["nothing", "mark", "moved"] {
            let w = World::new();
            let (d, project) = (w.d.clone(), w.project.clone());
            let db: Name = "a".parse().unwrap();
            let spec = serde_json::json!({ "name": db, "engine": "postgres" });
            let origin = Origin::Cli;
            let rec = serde_json::json!({ "spec": spec, "origin": origin });
            let rec: DatabaseRecord = serde_json::from_value(rec).unwrap();
            let done = d.mutate(&project, |p| {
                p.databases.insert(db.clone(), rec);
                Ok(())
            });
            done.await.unwrap();
            World::write(w.file("v:a"), "before");
            let done = d.mutate(&project, |p| {
                let id = take(p, Kind::Volume, &db, origin)?;
                p.databases.get_mut(&db).unwrap().restoring = Some(id.clone());
                Ok(id)
            });
            let id = done.await.unwrap();
            World::write(w.file("v:a"), "half");

            if stopped_at != "nothing" {
                let old = w.load();
                let mut new = Project::clone(&old);
                new.trash.get_mut(&id).unwrap().at = Some(db.clone());
                d.store.save_project(&project, &old, &new).unwrap();
            }
            if stopped_at == "moved" {
                std::fs::rename(w.trash_file("v", &id), w.file("v:a")).unwrap();
            }
            recover(&d).await;
            crate::databases::backup::recover_restores(&d)
                .await
                .unwrap();

            let p = w.load();
            assert!(p.trash.is_empty() && p.databases[&db].restoring.is_none());
            let now = std::fs::read_to_string(w.file("v:a")).unwrap();
            assert_eq!(now, "before", "stopped at {stopped_at}");
        }
    }

    /// The model is `proofs/Ownlab/Trash.lean`.
    #[tokio::test]
    async fn data_stays_with_its_owner_as_the_model_says() {
        let cases = include_str!("../testdata/trash.txt").split("case ").skip(1);
        for case in cases {
            let mut w = World::new();
            let (d, project) = (w.d.clone(), w.project.clone());
            for line in case.lines().skip(1) {
                let l: Vec<&str> = line.split(' ').collect();
                let name = |place: &str| -> Name { place[2..].parse().unwrap() };
                match l[0] {
                    "create" => {
                        let done = d.mutate(&project, |p| {
                            insert(p, l[1]);
                            Ok(())
                        });
                        done.await.unwrap();
                    }
                    "write" => {
                        if l[1].starts_with('v') {
                            let _guard = d.write_lock.lock().await;
                            out_of_the_way(&d, &project, &name(l[1])).await.unwrap();
                        }
                        World::write(w.file(l[1]), l[2]);
                    }
                    "delete" | "replace" => {
                        let kind = if l[1].starts_with('v') {
                            Kind::Volume
                        } else {
                            Kind::Bucket
                        };
                        let done = d.mutate(&project, |p| {
                            let id = take(p, kind, &name(l[1]), Origin::Cli)?;
                            if l[0] == "replace" {
                                insert(p, l[1]);
                            }
                            Ok(id)
                        });
                        w.ids.insert(l[2].to_owned(), done.await.unwrap());
                    }
                    "restore" => {
                        let done = restore(&d, &project, &w.ids[l[1]], Some(name(l[2]))).await;
                        assert_eq!(done.is_ok(), l[3] == "ok", "{line} in case {case}");
                    }
                    "purge" => {
                        purge(&d, &project, &w.ids[l[1]]).await.unwrap();
                    }
                    "crash" => w.set(l[1], l[2]),
                    "recover" => recover(&d).await,
                    "left" => {
                        assert_eq!(w.state(), l[1..].join(" "), "in case {case}");
                    }
                    _ => panic!("{line}"),
                }
            }
        }
    }
}
