//! How much disk space a project may take (`[limits]` in `config.toml`).
//!
//! Disks are sparse: they take space as guests write to them, when nobody
//! can refuse it any more. So a disk counts with the size it was promised,
//! and a project can't be promised more than its limit. What has no size of
//! its own counts with what it takes: objects, snapshots, backups, and the
//! trash.
//!
//! Images aren't counted, since projects share them, nor are logs, which
//! have a limit of their own.

use anyhow::{Result, bail};
use bytesize::ByteSize;
use ownlab_api::api::{BackupStatus, TrashedResource};
use ownlab_api::name::Name;
use ownlab_api::resource::{WorkloadKind, WorkloadSpec};

use crate::api::ConflictError;
use crate::daemon::Daemon;
use crate::store::Project;

/// A container's scratch disk, unless it says otherwise.
pub const DEFAULT_SCRATCH: u64 = 2 << 30;

/// The most bytes that `project` may take, if there is a limit.
fn limit(d: &Daemon, project: &Name) -> Option<u64> {
    let limits = &d.cfg.settings.limits;
    let own = limits.project_disks.get(project).copied();
    own.or(limits.project_disk).map(|size| size.as_u64())
}

/// What the disk of one of its instances may grow to. `None` for a VM whose
/// disk is as large as its image.
fn disk(w: &WorkloadSpec) -> Option<u64> {
    match w.kind {
        WorkloadKind::Container => {
            let scratch = w.scratch.as_ref().map(|s| s.size.as_u64());
            Some(scratch.unwrap_or(DEFAULT_SCRATCH))
        }
        WorkloadKind::Vm => w.disk.map(|size| size.as_u64()),
    }
}

/// What the disks of a project may grow to.
fn promised(p: &Project) -> u64 {
    let volumes = p.volumes.values().map(|v| v.spec.size.as_u64());
    let disks = p.workloads.values().map(|w| {
        let each = disk(&w.spec).unwrap_or(0);
        each.saturating_mul(u64::from(w.spec.replicas))
    });
    volumes.chain(disks).fold(0, u64::saturating_add)
}

/// What the rest takes, other than its buckets.
fn taken(d: &Daemon, project: &Name, p: &Project) -> Result<u64> {
    let snapshots: u64 = p.snapshots.values().map(|s| s.bytes).sum();
    let backups = d.store.backups(project)?;
    let backups = backups
        .iter()
        .filter(|b| b.status == BackupStatus::Succeeded)
        .map(|b| b.bytes)
        .sum::<u64>();
    let mut trash = 0;
    for (id, rec) in &p.trash {
        if let TrashedResource::Volume(v) = &rec.resource {
            trash += if rec.at.is_some() {
                // Not moved yet, and maybe still written to.
                v.size.as_u64()
            } else {
                d.volumes_on(v.drive.as_ref())?
                    .trash_usage(project.as_str(), id)
            };
        }
    }
    // Disks of VMs that weren't promised: those as large as their image, and
    // those kept of replicas that are gone.
    let mut disks = 0;
    for w in p.workloads.values().map(|w| &w.spec) {
        if w.kind != WorkloadKind::Vm {
            continue;
        }
        let replicas = if w.disk.is_some() { w.replicas } else { 0 };
        let promised: Vec<_> = (0..replicas)
            .map(|slot| d.cfg.vm_disk(project.as_str(), w.name.as_str(), slot))
            .collect();
        let Ok(files) = std::fs::read_dir(d.cfg.vm_dir(project.as_str(), w.name.as_str())) else {
            continue;
        };
        disks += files
            .flatten()
            .map(|f| f.path())
            .filter(|f| !promised.contains(f))
            .map(|f| ownlab_storage::allocated(&f))
            .sum::<u64>();
    }
    Ok(snapshots + backups + trash + disks)
}

/// What the buckets of a project may take.
pub fn for_buckets(d: &Daemon, project: &Name, p: &Project) -> Option<u64> {
    let limit = limit(d, project)?;
    // Without knowing what the rest takes, nothing more.
    let rest = taken(d, project, p).unwrap_or(u64::MAX);
    Some(limit.saturating_sub(rest.saturating_add(promised(p))))
}

fn over(project: &Name, limit: u64, total: u64) -> ConflictError {
    ConflictError(format!(
        "project `{project}` may take {} of disk space, and this makes it {}: its volumes and \
         its instances' disks at their full size, and its buckets, snapshots, backups, and \
         trash (the limit is set with `[limits]` in config.toml)",
        ByteSize(limit),
        ByteSize(total)
    ))
}

/// Refuse a change after which the project could take more than it may.
/// What doesn't make that worse is fine: the limit may be newer than what
/// there is.
pub async fn check(d: &Daemon, project: &Name, old: &Project, new: &Project) -> Result<()> {
    let Some(limit) = limit(d, project) else {
        return Ok(());
    };
    let unsized_vm = |w: &WorkloadSpec| disk(w).is_none();
    let fresh = new.workloads.values().map(|w| &w.spec).find(|w| {
        let before = old.workloads.get(&w.name).map(|w| &w.spec);
        unsized_vm(w) && before.is_none_or(|b| !unsized_vm(b) || b.replicas < w.replicas)
    });
    if let Some(vm) = fresh {
        bail!(ConflictError(format!(
            "VM `{}` needs a `disk` size: the disk space of project `{project}` is limited",
            vm.name
        )));
    }
    let size = |p| anyhow::Ok(promised(p).saturating_add(taken(d, project, p)?));
    let (before, after) = (size(old)?, size(new)?);
    if after <= before {
        return Ok(());
    }
    let total = after.saturating_add(d.objects.project_size(project.as_str()).await?);
    if total > limit {
        bail!(over(project, limit, total));
    }
    Ok(())
}

/// Refuse to store `bytes` more for the project than there is now.
pub async fn check_more(d: &Daemon, project: &Name, bytes: u64) -> Result<()> {
    let Some(limit) = limit(d, project) else {
        return Ok(());
    };
    let p = d.store.load_project(project)?;
    let total = promised(&p)
        .saturating_add(taken(d, project, &p)?)
        .saturating_add(d.objects.project_size(project.as_str()).await?)
        .saturating_add(bytes);
    if total > limit {
        bail!(over(project, limit, total));
    }
    Ok(())
}

/// Refuse another run of a job next to `others` that still go on: only the
/// disk of one was promised.
pub async fn check_runs(d: &Daemon, project: &Name, w: &WorkloadSpec, others: usize) -> Result<()> {
    if others == 0 {
        return Ok(());
    }
    let more = disk(w).unwrap_or(0).saturating_mul(others as u64);
    check_more(d, project, more).await
}

/// Refuse an image that is larger than the disk that was promised: the disk
/// would be as large as the image says.
pub fn check_image(d: &Daemon, project: &Name, w: &WorkloadSpec, image: u64) -> Result<()> {
    if limit(d, project).is_some() && image > disk(w).unwrap_or(0) {
        bail!(
            "the image's disk is {}: set `disk` to that or more (the disk space of project \
             `{project}` is limited)",
            ByteSize(image)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ownlab_api::api::Origin;

    use super::*;
    use crate::store::{SnapshotRecord, VolumeRecord, WorkloadRecord};

    const GIB: u64 = 1 << 30;

    fn daemon(dir: &std::path::Path, limits: &str) -> Arc<Daemon> {
        let settings = crate::paths::Settings::parse(&format!("[limits]\n{limits}")).unwrap();
        crate::inner::test_daemon_with(dir, settings)
    }

    fn workload(json: serde_json::Value) -> WorkloadRecord {
        WorkloadRecord::new(serde_json::from_value(json).unwrap(), Origin::Cli)
    }

    async fn volume(d: &Arc<Daemon>, project: &str, name: &str, gib: u64) -> Result<()> {
        let name: Name = name.parse().unwrap();
        let record = VolumeRecord {
            spec: ownlab_api::resource::VolumeSpec {
                name: name.clone(),
                size: ByteSize(gib * GIB),
                drive: None,
            },
            origin: Origin::Cli,
            database: None,
            from: None,
        };
        d.mutate(&project.parse().unwrap(), |p| {
            p.volumes.insert(name, record);
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn a_project_is_promised_no_more_than_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let limits = "project_disk = \"10GiB\"\nproject_disks = { big = \"100GiB\" }";
        let d = daemon(dir.path(), limits);
        volume(&d, "shop", "a", 6).await.unwrap();
        let e = volume(&d, "shop", "b", 5).await.unwrap_err().to_string();
        assert!(
            e.contains("may take 10.0 GiB") && e.contains("11.0 GiB"),
            "{e}"
        );
        // Each project has its own, and some another one.
        volume(&d, "other", "b", 5).await.unwrap();
        volume(&d, "big", "b", 50).await.unwrap();

        // Every replica has a disk: 2 GiB, if it doesn't say.
        let shop: Name = "shop".parse().unwrap();
        let web = |replicas| {
            workload(serde_json::json!({
                "name": "web", "kind": "container", "image": "nginx", "replicas": replicas,
            }))
        };
        let put = async |w: WorkloadRecord| {
            let name = w.spec.name.clone();
            d.mutate(&shop, |p| {
                p.workloads.insert(name, w);
                Ok(())
            })
            .await
        };
        assert!(put(web(3)).await.is_err());
        put(web(2)).await.unwrap();

        // A VM has to say how large its disk is.
        let vm = |disk: Option<&str>| {
            workload(serde_json::json!({
                "name": "box", "kind": "vm", "image": "/img/debian.qcow2", "disk": disk,
            }))
        };
        let e = put(vm(None)).await.unwrap_err().to_string();
        assert!(e.contains("needs a `disk` size"), "{e}");
        let sized = vm(Some("3GiB"));
        check_image(&d, &shop, &sized.spec, 3 * GIB).unwrap();
        check_image(&d, &shop, &sized.spec, 4 * GIB).unwrap_err();

        // Full: nothing more, not even a second run of a job.
        check_more(&d, &shop, 0).await.unwrap();
        check_more(&d, &shop, 1).await.unwrap_err();
        check_runs(&d, &shop, &web(1).spec, 0).await.unwrap();
        check_runs(&d, &shop, &web(1).spec, 1).await.unwrap_err();
        let p = d.store.load_project(&shop).unwrap();
        assert_eq!(for_buckets(&d, &shop, &p), Some(0));
        // Less is fine.
        put(web(1)).await.unwrap();
        let p = d.store.load_project(&shop).unwrap();
        assert_eq!(for_buckets(&d, &shop, &p), Some(2 * GIB));
    }

    /// The limit is set when a project is over it already.
    #[tokio::test]
    async fn what_there_is_stays() {
        let dir = tempfile::tempdir().unwrap();
        let d = daemon(dir.path(), "project_disk = \"10GiB\"");
        let shop: Name = "shop".parse().unwrap();
        let none = Project::default();
        let mut p = Project::default();
        let snapshot = SnapshotRecord {
            spec: workload(serde_json::json!({
                "name": "web", "kind": "container", "image": "nginx",
            }))
            .spec,
            instance: "web-0".into(),
            created_at: time::OffsetDateTime::now_utc(),
            volumes: Vec::new(),
            image_digest: None,
            host: String::new(),
            addresses: Vec::new(),
            bytes: 20 * GIB,
            temporary: false,
        };
        p.snapshots.insert("old".parse().unwrap(), snapshot);
        d.store.save_project(&shop, &none, &p).unwrap();
        // Changes that take no more go through, others don't.
        d.mutate(&shop, |p| {
            p.policy.source = "# nothing".into();
            Ok(())
        })
        .await
        .unwrap();
        volume(&d, "shop", "a", 1).await.unwrap_err();
        d.mutate(&shop, |p| {
            p.snapshots.clear();
            Ok(())
        })
        .await
        .unwrap();
        volume(&d, "shop", "a", 1).await.unwrap();
    }

    #[tokio::test]
    async fn without_a_limit_everything_goes() {
        let dir = tempfile::tempdir().unwrap();
        let d = daemon(dir.path(), "");
        volume(&d, "shop", "a", 1 << 20).await.unwrap();
        let shop = "shop".parse().unwrap();
        let p = d.store.load_project(&shop).unwrap();
        assert_eq!(for_buckets(&d, &shop, &p), None);
        check_more(&d, &shop, u64::MAX).await.unwrap();
    }
}
