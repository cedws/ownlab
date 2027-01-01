//! Snapshots of running instances: taking them, going back to them, and
//! starting copies (forks) from them.
//!
//! A snapshot holds everything an instance is made of: its memory and
//! devices, as cloud-hypervisor saves them, its own disk, and its volumes,
//! all of the same moment (the guest is paused meanwhile). It is a directory
//! `<data_dir>/snapshots/<project>/<name>` and a [`SnapshotRecord`].
//!
//! Restoring and forking only change what a workload is to start from
//! ([`Resume`]); its instance then copies the disks out of the snapshot and
//! goes on from the memory ([`crate::instance`]). That happens once per
//! replica: when such an instance ends, its successor boots like any other.
//!
//! - A **container** resumed from a snapshot is told by its guest agent who
//!   it is now ([`ownlab_api::guest::Identity`]).
//! - A **VM** has no agent. Its memory is only used where its addresses are
//!   the same, which is when it is restored in place. A fork boots from the
//!   disk, as after a power cut, and cloud-init sets it up as a new machine.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use axum::Json;
use axum::extract::{Path as UrlPath, State};
use axum::http::{Method, StatusCode};
use ownlab_api::api::{ForkRequest, Origin, SnapshotView, TakeSnapshot, WorkloadView};
use ownlab_api::guest;
use ownlab_api::name::Name;
use ownlab_api::resource::{VolumeSpec, WorkloadKind, WorkloadSpec};
use ownlab_api::status::InstanceState;
use time::OffsetDateTime;

use crate::api::routes::{Api, read, write};
use crate::api::{ConflictError, D, NotFoundError, R, name};
use crate::daemon::{Attachment, Daemon};
use crate::store::{
    Project, Resume, SavedVolume, SnapshotRecord, TrashRecord, VolumeRecord, WorkloadRecord,
};

/// Held while a snapshot is taken (one at a time: each writes a guest's
/// memory to disk), while leftovers are removed, and while the disk of a
/// volume is made larger ([`crate::grow`]).
pub static TAKING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SCRATCH: &str = "scratch.ext4";
const VM_DISK: &str = "disk.qcow2";

fn volume_file(volume: &Name) -> String {
    format!("volume-{volume}.ext4")
}

/// A snapshot's files.
#[derive(Debug, Clone)]
pub struct Files(PathBuf);

impl Files {
    pub fn of(d: &Daemon, project: &Name, snapshot: &Name) -> Self {
        Self(d.cfg.snapshot_dir(project.as_str(), snapshot.as_str()))
    }

    /// The saved VM ([`ownlab_vmm::saved`]).
    pub fn vm(&self) -> &Path {
        &self.0
    }

    pub fn scratch(&self) -> PathBuf {
        self.0.join(SCRATCH)
    }

    pub fn vm_disk(&self) -> PathBuf {
        self.0.join(VM_DISK)
    }

    pub fn volume(&self, volume: &Name) -> PathBuf {
        self.0.join(volume_file(volume))
    }
}

/// What a snapshot's memory depends on: cloud-hypervisor's version, and the
/// kind of CPU.
pub async fn host(d: &Daemon) -> Result<String> {
    let out = tokio::process::Command::new(&d.cfg.tools.cloud_hypervisor)
        .arg("--version")
        .output()
        .await
        .context("running cloud-hypervisor")?;
    let cpuinfo = tokio::fs::read_to_string("/proc/cpuinfo").await?;
    let version = String::from_utf8_lossy(&out.stdout);
    Ok(format!("{}, {}", version.trim(), cpu(&cpuinfo)))
}

/// The first CPU's model, or the parts of it Arm CPUs give.
fn cpu(cpuinfo: &str) -> String {
    let first = cpuinfo.split("\n\n").next().unwrap_or_default();
    let fields: Vec<String> = first
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
        .filter(|(k, _)| {
            matches!(
                *k,
                "model name" | "CPU implementer" | "CPU variant" | "CPU part" | "CPU revision"
            )
        })
        .map(|(k, v)| format!("{k} {v}"))
        .collect();
    fields.join(" ")
}

/// What an instance is to start from.
#[derive(Debug, Clone)]
pub struct Start {
    pub snapshot: Name,
    pub record: SnapshotRecord,
    pub files: Files,
    /// Without its memory.
    pub afresh: bool,
}

/// The snapshot the workload's replica `slot` is to start from, if any.
pub fn start(
    d: &Daemon,
    project: &Name,
    workload: &WorkloadRecord,
    slot: Option<u32>,
) -> Result<Option<Start>> {
    let Some(resume) = &workload.resume else {
        return Ok(None);
    };
    if !slot.is_some_and(|s| resume.slots.contains(&s)) {
        return Ok(None);
    }
    let snapshot = resume.snapshot.clone();
    let p = d.store.load_project(project)?;
    Ok(Some(Start {
        record: find(&p, &snapshot)?.clone(),
        files: Files::of(d, project, &snapshot),
        snapshot,
        afresh: resume.afresh,
    }))
}

/// The addresses a guest knows itself by.
pub fn addresses(nets: &[Attachment]) -> Vec<String> {
    nets.iter()
        .map(|a| {
            let ip6 = a.ip6.map(|ip| ip.to_string()).unwrap_or_default();
            format!("{} {} {ip6}", a.mac, a.ip)
        })
        .collect()
}

/// The instance a snapshot is taken of.
struct Source {
    name: String,
    nets: Vec<Attachment>,
    slot: u32,
    image_digest: Option<String>,
}

fn source(
    d: &Daemon,
    project: &Name,
    workload: &WorkloadRecord,
    instance: Option<&str>,
) -> Result<Source> {
    let wname = &workload.spec.name;
    let rt = d.rt();
    let mut running = rt.instances.values().filter(|i| {
        i.belongs_to(project, wname)
            && i.live()
            && instance.is_none_or(|name| i.status.name == name)
    });
    let Some(i) = running.next() else {
        match instance {
            Some(name) => bail!(NotFoundError(format!("a running instance `{name}`"))),
            None => bail!(ConflictError(format!("`{wname}` isn't running"))),
        }
    };
    if let Some(other) = running.next() {
        bail!(ConflictError(format!(
            "`{wname}` has several instances; say which one (e.g. {} or {})",
            i.status.name, other.status.name
        )));
    }
    let Some(slot) = i.slot.filter(|_| {
        i.status.state == InstanceState::Running && i.generation == workload.generation
    }) else {
        bail!(ConflictError(format!(
            "{} is starting or stopping; try again shortly",
            i.status.name
        )));
    };
    Ok(Source {
        name: i.status.name.clone(),
        nets: i.nets.clone(),
        slot,
        image_digest: i.image_digest.clone(),
    })
}

/// Take a snapshot. Returns its name.
async fn take(d: &Arc<Daemon>, project: &Name, req: TakeSnapshot, temporary: bool) -> Result<Name> {
    // On its own: whoever asked may hang up, but a paused guest has to be
    // resumed.
    let (d, project) = (d.clone(), project.clone());
    tokio::spawn(async move { take_now(&d, &project, req, temporary).await }).await?
}

async fn take_now(
    d: &Arc<Daemon>,
    project: &Name,
    req: TakeSnapshot,
    temporary: bool,
) -> Result<Name> {
    let _taking = TAKING.lock().await;
    let p = d.store.load_project(project)?;
    let workload = p
        .workloads
        .get(&req.workload)
        .ok_or_else(|| NotFoundError(format!("workload `{}`", req.workload)))?;
    refuse(workload)?;
    let name = match req.name {
        Some(name) => name,
        None => suffixed(&req.workload)?,
    };
    if p.snapshots.contains_key(&name) {
        bail!(ConflictError(format!("snapshot `{name}` already exists")));
    }
    if d.sleep.is_asleep(project, &req.workload) {
        bail!(ConflictError(format!(
            "`{0}` is asleep; start it first (`ownlab start {0}`)",
            req.workload
        )));
    }
    // It isn't to fall asleep meanwhile.
    let _in_use = crate::sleep::hold(d, project, &req.workload);
    let source = source(d, project, workload, req.instance.as_deref())?;

    let mut volumes = Vec::new();
    let mut disks = vec![match workload.spec.kind {
        WorkloadKind::Container => (
            d.cfg.scratch_dir().join(format!("{}.ext4", source.name)),
            SCRATCH.to_owned(),
        ),
        WorkloadKind::Vm => (
            d.cfg
                .vm_disk(project.as_str(), req.workload.as_str(), source.slot),
            VM_DISK.to_owned(),
        ),
    }];
    for m in &workload.spec.mounts {
        let v = p
            .volumes
            .get(&m.volume)
            .with_context(|| format!("volume `{}` does not exist", m.volume))?;
        let path = d
            .volumes_on(v.spec.drive.as_ref())?
            .path(project.as_str(), m.volume.as_str());
        volumes.push(v.spec.clone());
        disks.push((path, volume_file(&m.volume)));
    }

    let on_disk = disks
        .iter()
        .map(|(path, _)| ownlab_storage::allocated(path));
    let most = on_disk.sum::<u64>() + workload.spec.memory.as_u64();
    crate::quota::check_more(d, project, most).await?;

    let dir = d.cfg.snapshot_dir(project.as_str(), name.as_str());
    let partial = d
        .cfg
        .snapshots_dir()
        .join(project.as_str())
        .join(format!("{name}.partial"));
    // Leftovers of one that failed; no record names them.
    for old in [&dir, &partial] {
        let _ = tokio::fs::remove_dir_all(old).await;
    }
    tokio::fs::create_dir_all(&partial).await?;
    let started = std::time::Instant::now();
    let saved = save(d, &source, workload.spec.kind, &disks, &partial).await;
    let result = async {
        let paused = saved?;
        let bytes = finish(&partial).await?;
        tokio::fs::rename(&partial, &dir).await?;
        let record = SnapshotRecord {
            spec: workload.spec.declared(),
            instance: source.name.clone(),
            created_at: OffsetDateTime::now_utc(),
            volumes,
            image_digest: source.image_digest.clone(),
            host: host(d).await?,
            addresses: addresses(&source.nets),
            bytes,
            temporary,
        };
        d.mutate(project, |p| {
            p.snapshots.insert(name.clone(), record);
            Ok(())
        })
        .await?;
        tracing::info!(
            %project, instance = %source.name, snapshot = %name,
            paused_ms = paused.as_millis(), took_ms = started.elapsed().as_millis(),
            "snapshot taken"
        );
        Ok(())
    }
    .await;
    if let Err(e) = result {
        for dir in [&dir, &partial] {
            let _ = tokio::fs::remove_dir_all(dir).await;
        }
        return Err(e);
    }
    Ok(name)
}

/// Pause the instance and write what it is made of to `to`. Returns how long
/// it was paused.
async fn save(
    d: &Daemon,
    source: &Source,
    kind: WorkloadKind,
    disks: &[(PathBuf, String)],
    to: &Path,
) -> Result<std::time::Duration> {
    let instance = d.cfg.instance_dir(&source.name);
    if kind == WorkloadKind::Container {
        // Before its agent listens, a guest is still setting itself up as
        // who it is, and couldn't be told otherwise.
        ownlab_vmm::vsock_connect(&instance.join("vsock.sock"), guest::AGENT_PORT)
            .await
            .map_err(|_| {
                ConflictError(format!(
                    "{} is still booting; try again shortly",
                    source.name
                ))
            })?;
    }
    let staging = d.cfg.snapshot_staging_dir(&source.name);
    let vm = ownlab_vmm::Api::new(instance.join("api.sock"));
    let memory = vm.memory().await?;
    let on_disk: u64 = disks
        .iter()
        .map(|(path, _)| ownlab_storage::allocated(path))
        .sum();
    ownlab_storage::check_room(&staging, memory + on_disk)?;

    let start = std::time::Instant::now();
    vm.pause().await?;
    let saved = async {
        vm.snapshot(&staging).await?;
        let copies: Vec<_> = disks
            .iter()
            .map(|(from, file)| (from.clone(), to.join(file)))
            .collect();
        tokio::task::spawn_blocking(move || {
            for (from, to) in copies {
                ownlab_storage::copy_image(&from, &to)
                    .with_context(|| format!("copying {}", from.display()))?;
            }
            anyhow::Ok(())
        })
        .await?
    }
    .await;
    // Whatever happened, the guest goes on.
    let resumed = vm.resume().await;
    let paused = start.elapsed();
    // The VMM may only write to the staging directory, so what it wrote is
    // moved out of there.
    let mut moved = Ok(());
    for file in ownlab_vmm::saved::FILES {
        let from = staging.join(file);
        if saved.is_ok() {
            moved = moved.and(tokio::fs::rename(&from, to.join(file)).await);
        } else {
            let _ = tokio::fs::remove_file(&from).await;
        }
    }
    resumed.with_context(|| format!("resuming {}", source.name))?;
    saved?;
    moved?;
    ownlab_vmm::saved::check(to)?;
    Ok(paused)
}

/// Make a snapshot's files small and lasting. Returns the bytes they take.
async fn finish(dir: &Path) -> Result<u64> {
    let dir = dir.to_owned();
    tokio::task::spawn_blocking(move || {
        ownlab_storage::sparsify(&dir.join("memory-ranges"))?;
        let mut bytes = 0;
        for file in std::fs::read_dir(&dir)? {
            let path = file?.path();
            std::fs::File::open(&path)?.sync_all()?;
            bytes += ownlab_storage::allocated(&path);
        }
        std::fs::File::open(&dir)?.sync_all()?;
        Ok(bytes)
    })
    .await?
}

/// Refuse what snapshots aren't for.
fn refuse(w: &WorkloadRecord) -> Result<()> {
    if let Some(db) = &w.database {
        bail!(ConflictError(format!(
            "`{db}` is a database: use its backups (`ownlab db backup {db}`)"
        )));
    }
    if w.spec.is_job() {
        bail!(ConflictError(format!("`{}` is a job", w.spec.name)));
    }
    Ok(())
}

fn suffixed(base: &Name) -> Result<Name> {
    Ok(format!("{base}-{}", crate::daemon::random_suffix()).parse()?)
}

/// The snapshot, if there is one of that name to use.
fn find<'p>(p: &'p Project, snapshot: &Name) -> Result<&'p SnapshotRecord> {
    p.snapshots
        .get(snapshot)
        .ok_or_else(|| NotFoundError(format!("snapshot `{snapshot}`")).into())
}

/// Whether the memory in a snapshot can be used here.
fn check_host(snap: &SnapshotRecord, host: &str) -> Result<()> {
    // A VM boots from its disk instead.
    if snap.spec.kind == WorkloadKind::Container && snap.host != host {
        bail!(ConflictError(format!(
            "the snapshot was taken on {}, and this is {host}: a guest's memory can't move \
             between them",
            snap.host
        )));
    }
    Ok(())
}

/// Take the snapshot's workload back to it.
async fn restore(d: &Arc<Daemon>, project: &Name, snapshot: &Name) -> Result<Name> {
    let host = host(d).await?;
    d.mutate(project, |p| {
        restored(p, snapshot, &host, |workload, volume| {
            refuse_if_used_by_another(d, project, workload, volume)
        })
    })
    .await
}

/// What restoring does to a project. `check` says if a volume can be replaced
/// for a workload.
fn restored(
    p: &mut Project,
    snapshot: &Name,
    host: &str,
    check: impl Fn(&Name, &Name) -> Result<()>,
) -> Result<Name> {
    let snap = find(p, snapshot)?.clone();
    check_host(&snap, host)?;
    let wname = snap.spec.name.clone();
    let Some(w) = p.workloads.get(&wname) else {
        bail!(ConflictError(format!(
            "workload `{wname}` is gone; fork the snapshot to bring it back"
        )));
    };
    refuse(w)?;
    if w.spec.kind != snap.spec.kind {
        bail!(ConflictError(format!(
            "workload `{wname}` is a {} now",
            w.spec.kind
        )));
    }
    let replicas = w.spec.replicas;
    if replicas > 1 && snap.spec.kind == WorkloadKind::Vm {
        bail!(ConflictError(format!(
            "`{wname}` has {replicas} replicas, each with a disk of its own; fork the \
             snapshot instead"
        )));
    }
    for v in &snap.volumes {
        check(&wname, &v.name)?;
        replace_volume(p, snapshot, v)?;
    }
    let w = p.workloads.get_mut(&wname).context("it was just there")?;
    w.spec = WorkloadSpec {
        // What applies to the workload rather than to an instance.
        replicas,
        service: w.spec.service.clone(),
        history: w.spec.history,
        idle: w.spec.idle,
        ..snap.spec
    };
    w.generation += 1;
    w.completed = None;
    w.stopped = false;
    w.resume = Some(Resume {
        snapshot: snapshot.clone(),
        slots: (0..replicas).collect(),
        afresh: false,
    });
    Ok(wname)
}

fn refuse_if_used_by_another(
    d: &Daemon,
    project: &Name,
    workload: &Name,
    volume: &Name,
) -> Result<()> {
    let rt = d.rt();
    let other = rt.instances.values().find(|i| {
        i.live()
            && i.status.project == *project
            && i.status.workload != *workload
            && i.volumes.contains(volume)
    });
    match other {
        Some(i) => bail!(ConflictError(format!(
            "volume `{volume}` is in use by {}; stop it first",
            i.status.name
        ))),
        None => Ok(()),
    }
}

/// Send a volume to the trash and put a new one in its place, for the
/// instance to fill from the snapshot.
fn replace_volume(p: &mut Project, snapshot: &Name, saved: &VolumeSpec) -> Result<()> {
    let mut spec = saved.clone();
    if let Some(current) = p.volumes.get(&saved.name) {
        if let Some(db) = &current.database {
            bail!(ConflictError(format!(
                "volume `{}` belongs to database `{db}` now",
                saved.name
            )));
        }
        spec = VolumeSpec {
            size: current.spec.size.max(saved.size),
            ..current.spec.clone()
        };
        crate::trash::take(p, crate::trash::Kind::Volume, &saved.name, Origin::Cli)?;
    }
    p.volumes.insert(
        spec.name.clone(),
        VolumeRecord {
            spec,
            origin: Origin::Cli,
            database: None,
            from: Some(SavedVolume {
                snapshot: snapshot.clone(),
                volume: saved.name.clone(),
            }),
        },
    );
    Ok(())
}

/// Add the workload `new`, to start from the snapshot.
async fn fork(d: &Arc<Daemon>, project: &Name, snapshot: &Name, new: &Name) -> Result<()> {
    let host = host(d).await?;
    d.mutate(project, |p| add_fork(p, snapshot, &host, new))
        .await
}

fn add_fork(p: &mut Project, snapshot: &Name, host: &str, new: &Name) -> Result<()> {
    let snap = find(p, snapshot)?.clone();
    check_host(&snap, host)?;
    if p.workloads.contains_key(new) {
        bail!(ConflictError(format!("workload `{new}` already exists")));
    }
    let (spec, volumes) = forked(&snap, new)?;
    for (v, saved) in volumes.into_iter().zip(&snap.volumes) {
        if p.volumes.contains_key(&v.name) {
            bail!(ConflictError(format!("volume `{}` already exists", v.name)));
        }
        p.volumes.insert(
            v.name.clone(),
            VolumeRecord {
                spec: v,
                origin: Origin::Cli,
                database: None,
                from: Some(SavedVolume {
                    snapshot: snapshot.clone(),
                    volume: saved.name.clone(),
                }),
            },
        );
    }
    let mut w = WorkloadRecord::new(spec, Origin::Cli);
    w.resume = Some(Resume {
        snapshot: snapshot.clone(),
        slots: [0].into(),
        afresh: false,
    });
    p.workloads.insert(new.clone(), w);
    Ok(())
}

/// The spec of a fork called `new`, and its volumes. It can't have what only
/// one workload can: published ports and a Tailscale service. Without those
/// nothing would wake it, so it doesn't sleep.
fn forked(snap: &SnapshotRecord, new: &Name) -> Result<(WorkloadSpec, Vec<VolumeSpec>)> {
    let own = |volume: &Name| -> Result<Name> {
        format!("{new}-{volume}")
            .parse()
            .with_context(|| format!("naming the copy of volume `{volume}`"))
    };
    let mut spec = WorkloadSpec {
        name: new.clone(),
        replicas: 1,
        ports: Vec::new(),
        service: None,
        idle: None,
        ..snap.spec.clone()
    };
    for m in &mut spec.mounts {
        m.volume = own(&m.volume)?;
    }
    let volumes = snap
        .volumes
        .iter()
        .map(|v| {
            Ok(VolumeSpec {
                name: own(&v.name)?,
                ..v.clone()
            })
        })
        .collect::<Result<_>>()?;
    Ok((spec, volumes))
}

async fn delete(d: &Arc<Daemon>, project: &Name, snapshot: &Name) -> Result<()> {
    d.mutate(project, |p| deleted(p, snapshot)).await?;
    let dir = d.cfg.snapshot_dir(project.as_str(), snapshot.as_str());
    match tokio::fs::remove_dir_all(&dir).await {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("deleting {}", dir.display()))
        }
        _ => Ok(()),
    }
}

fn deleted(p: &mut Project, snapshot: &Name) -> Result<()> {
    find(p, snapshot)?;
    if let Some(what) = waiting(p, snapshot) {
        bail!(ConflictError(format!("{what} snapshot `{snapshot}`")));
    }
    p.snapshots.remove(snapshot);
    Ok(())
}

/// What still needs the snapshot, and for what: a workload that has yet to
/// start from it, or a volume that has yet to be filled, also if that is in the
/// trash.
fn waiting(p: &Project, snapshot: &Name) -> Option<String> {
    let of = |from: &Option<SavedVolume>| from.as_ref().is_some_and(|f| f.snapshot == *snapshot);
    let mut workloads = p.workloads.iter();
    if let Some((name, _)) =
        workloads.find(|(_, w)| w.resume.as_ref().is_some_and(|r| r.snapshot == *snapshot))
    {
        return Some(format!("`{name}` is about to start from"));
    }
    if let Some((name, _)) = p.volumes.iter().find(|(_, v)| of(&v.from)) {
        return Some(format!(
            "volume `{name}`, which nothing has used since, has yet to get its data from"
        ));
    }
    let trashed = |(_, r): &(&String, &TrashRecord)| of(&r.from);
    p.trash.iter().find(trashed).map(|(id, r)| {
        format!(
            "volume `{}` in the trash (`{id}`; purge it first) would get its data from",
            r.resource.name()
        )
    })
}

/// Remove what interrupted snapshots, and deletions of some, left, and
/// temporary ones no fork needs any more.
pub async fn sweep(d: &Arc<Daemon>) -> Result<usize> {
    let _taking = TAKING.lock().await;
    let mut removed = 0;
    for (project, p) in d.store.all()? {
        // A new one's fork may be about to be made.
        let old = OffsetDateTime::now_utc() - time::Duration::minutes(10);
        let temporary = p.snapshots.iter().filter(|(_, s)| s.temporary);
        for (name, _) in temporary.filter(|(_, s)| s.created_at < old) {
            if waiting(&p, name).is_none() {
                delete(d, &project, name).await?;
                removed += 1;
            }
        }
    }
    // What no record names: none is being taken now.
    let entries = |dir: &Path| std::fs::read_dir(dir).into_iter().flatten().flatten();
    for project in entries(&d.cfg.snapshots_dir()) {
        let Some(name) = parsed(&project) else {
            continue;
        };
        let p = d.store.load_project(&name)?;
        for snapshot in entries(&project.path()) {
            let named = parsed(&snapshot).is_some_and(|name| p.snapshots.contains_key(&name));
            if !named && snapshot.path().is_dir() {
                std::fs::remove_dir_all(snapshot.path())?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}

fn parsed(entry: &std::fs::DirEntry) -> Option<Name> {
    entry.file_name().to_str()?.parse().ok()
}

/// An instance is about to run what the snapshot holds; it has its copies.
/// From here on its workload no longer starts from it.
pub async fn resumed(
    d: &Arc<Daemon>,
    project: &Name,
    workload: &Name,
    generation: u64,
    slot: u32,
    snapshot: &Name,
) -> Result<()> {
    {
        let _guard = d.write_lock.lock().await;
        if !d
            .store
            .resumed(project, workload, generation, slot, snapshot)?
        {
            bail!("the workload changed meanwhile");
        }
    }
    let p = d.store.load_project(project)?;
    if p.snapshots.get(snapshot).is_some_and(|s| s.temporary)
        && waiting(&p, snapshot).is_none()
        && let Err(e) = delete(d, project, snapshot).await
    {
        tracing::warn!(%project, %snapshot, "deleting a fork's snapshot: {e:#}");
    }
    Ok(())
}

// ----- API -----

pub fn routes() -> Api {
    const P: &str = "/v1/projects/{project}";
    let s = format!("{P}/snapshots");
    Api::default()
        .route(
            Method::GET,
            &s,
            read("list_snapshots", "Snapshots of instances, newest first"),
            list,
        )
        .route(
            Method::POST,
            &s,
            write(
                "take_snapshot",
                "Save a running instance: its memory, disk, and volumes",
            ),
            create,
        )
        .route(
            Method::DELETE,
            &format!("{s}/{{name}}"),
            write("delete_snapshot", "Delete a snapshot for good"),
            remove,
        )
        .route(
            Method::POST,
            &format!("{s}/{{name}}/restore"),
            write(
                "restore_snapshot",
                "Take a workload back to a snapshot; its volumes' present data goes to the trash",
            ),
            restore_snapshot,
        )
        .route(
            Method::POST,
            &format!("{s}/{{name}}/fork"),
            write("fork_snapshot", "Start a new workload from a snapshot"),
            fork_snapshot,
        )
        .route(
            Method::POST,
            &format!("{P}/workloads/{{name}}/fork"),
            write(
                "fork_workload",
                "Start a copy of a running instance as a new workload",
            ),
            fork_workload,
        )
}

fn view(project: &Name, name: &Name, s: &SnapshotRecord) -> SnapshotView {
    SnapshotView {
        project: project.clone(),
        name: name.clone(),
        workload: s.spec.name.clone(),
        kind: s.spec.kind,
        instance: s.instance.clone(),
        created_at: s.created_at,
        volumes: s.volumes.iter().map(|v| v.name.clone()).collect(),
        bytes: s.bytes,
    }
}

async fn list(State(d): D, UrlPath(project): UrlPath<String>) -> R<Json<Vec<SnapshotView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    let mut all: Vec<_> = p
        .snapshots
        .iter()
        .filter(|(_, s)| !s.temporary)
        .map(|(n, s)| view(&project, n, s))
        .collect();
    all.sort_by_key(|s| std::cmp::Reverse(s.created_at));
    Ok(Json(all))
}

async fn create(
    State(d): D,
    UrlPath(project): UrlPath<String>,
    Json(req): Json<TakeSnapshot>,
) -> R<Json<SnapshotView>> {
    let project = name(&project)?;
    let snapshot = take(&d, &project, req, false).await?;
    let p = d.store.load_project(&project)?;
    Ok(Json(view(&project, &snapshot, find(&p, &snapshot)?)))
}

async fn remove(
    State(d): D,
    UrlPath((project, snapshot)): UrlPath<(String, String)>,
) -> R<StatusCode> {
    delete(&d, &name(&project)?, &name(&snapshot)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn restore_snapshot(
    State(d): D,
    UrlPath((project, snapshot)): UrlPath<(String, String)>,
) -> R<Json<WorkloadView>> {
    let project = name(&project)?;
    let workload = restore(&d, &project, &name(&snapshot)?).await?;
    Ok(Json(crate::api::workload_view(&d, &project, &workload)?))
}

async fn fork_snapshot(
    State(d): D,
    UrlPath((project, snapshot)): UrlPath<(String, String)>,
    Json(req): Json<ForkRequest>,
) -> R<Json<WorkloadView>> {
    let project = name(&project)?;
    fork(&d, &project, &name(&snapshot)?, &req.name).await?;
    Ok(Json(crate::api::workload_view(&d, &project, &req.name)?))
}

async fn fork_workload(
    State(d): D,
    UrlPath((project, workload)): UrlPath<(String, String)>,
    Json(req): Json<ForkRequest>,
) -> R<Json<WorkloadView>> {
    let project = name(&project)?;
    // Before the work of taking a snapshot.
    if d.store
        .load_project(&project)?
        .workloads
        .contains_key(&req.name)
    {
        return Err(anyhow::Error::new(ConflictError(format!(
            "workload `{}` already exists",
            req.name
        )))
        .into());
    }
    let source = TakeSnapshot {
        workload: name(&workload)?,
        name: None,
        instance: req.instance,
    };
    let snapshot = take(&d, &project, source, true).await?;
    if let Err(e) = fork(&d, &project, &snapshot, &req.name).await {
        delete(&d, &project, &snapshot).await?;
        return Err(e.into());
    }
    Ok(Json(crate::api::workload_view(&d, &project, &req.name)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot() -> SnapshotRecord {
        let spec: WorkloadSpec = serde_json::from_value(serde_json::json!({
            "name": "api", "kind": "container", "image": "x", "replicas": 1,
            "ports": [{ "host": 8080, "guest": 80 }],
            "mounts": [{ "volume": "data", "path": "/data" }],
        }))
        .unwrap();
        SnapshotRecord {
            volumes: vec![VolumeSpec {
                name: "data".parse().unwrap(),
                size: bytesize::ByteSize::gib(1),
                drive: None,
            }],
            spec,
            instance: "api-abcde".into(),
            created_at: OffsetDateTime::UNIX_EPOCH,
            image_digest: None,
            host: "here".into(),
            addresses: Vec::new(),
            bytes: 0,
            temporary: false,
        }
    }

    /// The model is `proofs/Ownlab/Snapshots.lean`.
    #[test]
    fn projects_change_as_the_model_says() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::Store::open(&dir.path().join("db")).unwrap();
        let list = |s: &str| -> Vec<String> {
            let all = s.split(',').filter(|s| *s != "none");
            all.map(ToOwned::to_owned).collect()
        };
        let commas = |l: Vec<String>| {
            if l.is_empty() {
                "none".to_owned()
            } else {
                l.join(",")
            }
        };
        let name = |s: &str| -> Name { s.parse().unwrap() };
        let workload = |w: &str, mounts: &[String], replicas: u32, vm: bool| -> WorkloadSpec {
            let mounts = mounts
                .iter()
                .map(|m| serde_json::json!({ "volume": m, "path": format!("/{m}") }));
            let mounts: Vec<_> = mounts.collect();
            serde_json::from_value(serde_json::json!({
                "name": w, "kind": if vm { "vm" } else { "container" }, "image": "x",
                "replicas": replicas, "mounts": mounts,
            }))
            .unwrap()
        };
        let volume = |v: &str, size: u64| VolumeSpec {
            name: name(v),
            size: bytesize::ByteSize(size),
            drive: None,
        };
        let cases = include_str!("../testdata/snapshots.txt").split("case ");
        for (n, case) in cases.skip(1).enumerate() {
            let project = name(&format!("p{n}"));
            let mut p = Project::default();
            let mut refused = false;
            for line in case.lines().skip(1) {
                let l: Vec<&str> = line.split(' ').collect();
                let have = (*store.load_project(&project).unwrap()).clone();
                let done = match l[..] {
                    ["volume", v, size, database] => {
                        let rec = VolumeRecord {
                            spec: volume(v, size.parse().unwrap()),
                            origin: Origin::Cli,
                            database: (database == "true").then(|| name("db")),
                            from: None,
                        };
                        p.volumes.insert(name(v), rec);
                        Ok(())
                    }
                    ["workload", w, mounts, replicas, vm] => {
                        let replicas = replicas.parse().unwrap();
                        let spec = workload(w, &list(mounts), replicas, vm == "true");
                        p.workloads
                            .insert(name(w), WorkloadRecord::new(spec, Origin::Cli));
                        Ok(())
                    }
                    ["take", s, w] => {
                        let spec = p.workloads[&name(w)].spec.clone();
                        let mounted = spec
                            .mounts
                            .iter()
                            .map(|m| p.volumes[&m.volume].spec.clone());
                        let record = SnapshotRecord {
                            volumes: mounted.collect(),
                            spec,
                            ..snapshot()
                        };
                        p.snapshots.insert(name(s), record);
                        Ok(())
                    }
                    ["restore", s, in_use] => {
                        let in_use = list(in_use);
                        restored(&mut p, &name(s), "here", |_, v| {
                            anyhow::ensure!(!in_use.contains(&v.to_string()), "in use");
                            Ok(())
                        })
                        .map(drop)
                    }
                    ["fork", s, new] => add_fork(&mut p, &name(s), "here", &name(new)),
                    ["delete", s] => deleted(&mut p, &name(s)),
                    ["used", w, generation, slot, s] => {
                        let (generation, slot) =
                            (generation.parse().unwrap(), slot.parse().unwrap());
                        let used = store
                            .resumed(&project, &name(w), generation, slot, &name(s))
                            .unwrap();
                        p = (*store.load_project(&project).unwrap()).clone();
                        used.then_some(()).context("changed")
                    }
                    ["scale", w, replicas] => match p.workloads.get_mut(&name(w)) {
                        None => Err(anyhow::anyhow!("gone")),
                        Some(w) => {
                            let mut spec = w.spec.clone();
                            spec.replicas = replicas.parse().unwrap();
                            w.update(spec, Origin::Cli);
                            Ok(())
                        }
                    },
                    ["change", w, mounts] => match p.workloads.get_mut(&name(w)) {
                        None => Err(anyhow::anyhow!("gone")),
                        Some(rec) => {
                            let vm = rec.spec.kind == WorkloadKind::Vm;
                            let mut spec = workload(w, &list(mounts), rec.spec.replicas, vm);
                            // It is another one even if the mounts aren't.
                            spec.image = format!("x{}", rec.generation);
                            rec.update(spec, Origin::Cli);
                            Ok(())
                        }
                    },
                    ["boot", w] => {
                        if let Some(w) = p.workloads.get_mut(&name(w)) {
                            w.boot_afresh();
                        }
                        Ok(())
                    }
                    ["fill", v] => {
                        if let Some(v) = p.volumes.get_mut(&name(v)) {
                            v.from = None;
                        }
                        Ok(())
                    }
                    ["discard", v] => {
                        let volume = crate::trash::Kind::Volume;
                        let _ = crate::trash::take(&mut p, volume, &name(v), Origin::Cli);
                        Ok(())
                    }
                    ["remove", w] => {
                        p.workloads.remove(&name(w));
                        Ok(())
                    }
                    ["=", done, ..] => {
                        let size = |v: &VolumeSpec, from: &Option<SavedVolume>| {
                            let from = from.as_ref();
                            let from = from.map(|f| format!("{}/{}", f.snapshot, f.volume));
                            let from = from.unwrap_or_else(|| "-".into());
                            format!("{}:{}:{from}", v.name, v.size.as_u64())
                        };
                        let volumes = p.volumes.values();
                        let volumes = volumes.map(|v| size(&v.spec, &v.from)).collect();
                        let trash = p.trash.values().map(|t| match &t.resource {
                            ownlab_api::api::TrashedResource::Volume(v) => size(v, &t.from),
                            ownlab_api::api::TrashedResource::Bucket(_) => panic!("a bucket"),
                        });
                        let mut trash: Vec<String> = trash.collect();
                        trash.sort();
                        let workloads = p.workloads.values().map(|w| {
                            let mounts = w.spec.mounts.iter().map(|m| m.volume.to_string());
                            let resume = w.resume.as_ref().map_or("-".to_owned(), |r| {
                                let slots = r.slots.iter().map(ToString::to_string);
                                let slots = slots.collect::<Vec<_>>().join("+");
                                let afresh = if r.afresh { "!" } else { "" };
                                format!("{}:{slots}{afresh}", r.snapshot)
                            });
                            let mounts = mounts.collect::<Vec<_>>().join("+");
                            let (w, replicas) = (&w.spec.name, w.spec.replicas);
                            let generation = p.workloads[w].generation;
                            format!("{w}/{mounts}/{replicas}/{generation}/{resume}")
                        });
                        let workloads = workloads.collect();
                        let snapshots = p.snapshots.keys().map(ToString::to_string).collect();
                        let got = [volumes, trash, workloads, snapshots].map(commas).join(" ");
                        assert_eq!(got, l[2..].join(" "), "in case {case}");
                        assert_eq!(refused, done == "refused", "{line} in case {case}");
                        continue;
                    }
                    _ => panic!("{line}"),
                };
                if done.is_err() {
                    p = have.clone();
                }
                store.save_project(&project, &have, &p).unwrap();
                refused = done.is_err();
            }
        }
    }

    #[tokio::test]
    async fn applying_keeps_what_volumes_are_to_hold() {
        let dir = tempfile::tempdir().unwrap();
        let d = crate::inner::test_daemon(dir.path());
        let project: Name = "shop".parse().unwrap();
        let apply = async |toml: &str, prune| {
            let req = ownlab_api::api::ApplyRequest {
                manifest: ownlab_api::manifest::Manifest::from_toml(toml).unwrap(),
                secrets: std::collections::BTreeMap::new(),
                prune,
                dry_run: false,
            };
            crate::apply::apply(&d, req).await.unwrap();
        };
        let volume = "project = \"shop\"\n[[volume]]\nname = \"data\"\nsize = \"1GiB\"\n";
        let api = |env: &str| {
            format!(
                "{volume}[[workload]]\nname = \"api\"\nkind = \"container\"\nimage = \"x\"\n\
                 env = {{ A = \"{env}\" }}\nmounts = [{{ volume = \"data\", path = \"/data\" }}]\n"
            )
        };
        apply(&api("1"), false).await;
        let (snap, data): (Name, Name) = ("before".parse().unwrap(), "data".parse().unwrap());
        d.mutate(&project, |p| {
            p.snapshots.insert(snap.clone(), snapshot());
            restored(p, &snap, "here", |_, _| Ok(())).map(drop)
        })
        .await
        .unwrap();
        let from = Some(SavedVolume {
            snapshot: snap.clone(),
            volume: data.clone(),
        });

        // Before it has started from the snapshot.
        apply(&api("2"), true).await;
        let p = d.store.load_project(&project).unwrap();
        assert_eq!(p.volumes[&data].from, from);
        assert_eq!(p.workloads.values().next().unwrap().resume, None);
        assert!(delete(&d, &project, &snap).await.is_err());

        // Also if it is deleted, and brought back.
        apply("project = \"shop\"\n", true).await;
        let p = d.store.load_project(&project).unwrap();
        let (id, _) = p.trash.iter().find(|(_, r)| r.from == from).unwrap();
        assert!(delete(&d, &project, &snap).await.is_err());
        crate::trash::restore(&d, &project, id, None).await.unwrap();
        let p = d.store.load_project(&project).unwrap();
        assert_eq!(p.volumes[&data].from, from);
    }

    #[tokio::test]
    async fn what_was_left_behind_is_swept() {
        let tmp = tempfile::tempdir().unwrap();
        let d = crate::inner::test_daemon(tmp.path());
        let project: Name = "p".parse().unwrap();
        d.mutate(&project, |p| {
            p.snapshots.insert("kept".parse().unwrap(), snapshot());
            Ok(())
        })
        .await
        .unwrap();
        let dir = d.cfg.snapshots_dir();
        for path in [
            "p/kept",
            "p/deleted",
            "p/new.partial",
            "gone/old",
            ".staging/i",
        ] {
            std::fs::create_dir_all(dir.join(path)).unwrap();
        }
        assert_eq!(sweep(&d).await.unwrap(), 3);
        let there = |path| dir.join(path).exists();
        assert!(there("p/kept") && there(".staging/i"));
        assert!(!there("p/deleted") && !there("p/new.partial") && !there("gone/old"));
    }

    #[test]
    fn a_fork_shares_nothing_with_its_source() {
        let snap = snapshot();
        let (spec, volumes) = forked(&snap, &"api2".parse().unwrap()).unwrap();
        assert_eq!(spec.name.as_str(), "api2");
        assert_eq!(spec.ports, []);
        assert_eq!(spec.mounts[0].volume.as_str(), "api2-data");
        assert_eq!(volumes[0].name.as_str(), "api2-data");
        assert_eq!(volumes[0].size, snap.volumes[0].size);
    }

    #[test]
    fn restoring_keeps_the_present_data_in_the_trash() {
        let snap = snapshot();
        let s: Name = "s".parse().unwrap();
        let mut p = Project::default();
        // Gone meanwhile: it just comes back.
        replace_volume(&mut p, &s, &snap.volumes[0]).unwrap();
        assert!(p.trash.is_empty());
        // Grown meanwhile: it doesn't shrink.
        let name = snap.volumes[0].name.clone();
        p.volumes.get_mut(&name).unwrap().spec.size = bytesize::ByteSize::gib(2);
        replace_volume(&mut p, &s, &snap.volumes[0]).unwrap();
        assert_eq!(p.trash.len(), 1);
        assert_eq!(p.volumes[&name].spec.size, bytesize::ByteSize::gib(2));
    }

    #[test]
    fn only_containers_need_the_same_host() {
        let mut snap = snapshot();
        assert!(check_host(&snap, "here").is_ok());
        assert!(check_host(&snap, "there").is_err());
        snap.spec.kind = WorkloadKind::Vm;
        assert!(check_host(&snap, "there").is_ok());
    }

    #[test]
    fn tells_cpus_apart() {
        let intel = "processor\t: 0\nmodel name\t: Xeon\nflags\t: a b\n\nprocessor\t: 1\n";
        assert_eq!(cpu(intel), "model name Xeon");
        let arm = "processor\t: 0\nCPU implementer\t: 0x61\nCPU part\t: 0x000\n";
        assert_eq!(cpu(arm), "CPU implementer 0x61 CPU part 0x000");
    }
}
