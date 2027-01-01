//! Growing volumes that are in use.
//!
//! A volume's `size` can be raised while an instance has it attached. Every
//! reconciler pass compares what running instances have with what is wanted
//! ([`check`]), so it doesn't matter how the size was changed, or whether the
//! instance was still booting then. cloud-hypervisor resizes the disk, and the
//! guest agent the filesystem on it. Full VMs have no agent: there, whoever
//! runs the VM grows the filesystem.
//!
//! What can't be grown live grows when an instance next attaches the volume.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ownlab_api::guest::AgentRequest;
use ownlab_api::name::Name;
use ownlab_api::resource::WorkloadKind;
use ownlab_api::status::InstanceState;

use crate::daemon::Daemon;
use crate::store::Project;

/// Disks are made of sectors.
const SECTOR: u64 = 512;

/// How long a guest gets to grow a filesystem, which includes finishing its
/// boot.
const GUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// A volume an instance has attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeDisk {
    pub serial: String,
    pub path: PathBuf,
    /// Its size in bytes, or the one it was last asked to have: each size is
    /// tried once.
    pub size: u64,
}

struct Growth {
    project: Name,
    instance: String,
    workload: Name,
    kind: WorkloadKind,
    volume: Name,
    disk: VolumeDisk,
}

/// Grow what running instances have attached to the size it should have.
pub fn check<P: std::ops::Deref<Target = Project>>(d: &Arc<Daemon>, projects: &BTreeMap<Name, P>) {
    let mut growths = Vec::new();
    for i in d.rt().instances.values_mut() {
        let Some(project) = projects.get(&i.status.project) else {
            continue;
        };
        let Some(workload) = project.workloads.get(&i.status.workload) else {
            continue;
        };
        if i.status.state != InstanceState::Running || i.stop_requested || i.orphaned || !i.live() {
            continue;
        }
        for (volume, disk) in outgrown(&mut i.volume_disks, project) {
            growths.push(Growth {
                project: i.status.project.clone(),
                instance: i.status.name.clone(),
                workload: i.status.workload.clone(),
                kind: workload.spec.kind,
                volume,
                disk,
            });
        }
    }
    for g in growths {
        tokio::spawn(run(d.clone(), g));
    }
}

/// The attached volumes that are to be larger, at their new size, which is
/// noted as tried.
fn outgrown(
    attached: &mut BTreeMap<Name, VolumeDisk>,
    project: &Project,
) -> Vec<(Name, VolumeDisk)> {
    let mut out = Vec::new();
    for (name, disk) in attached {
        let Some(volume) = project.volumes.get(name) else {
            continue;
        };
        let size = volume.spec.size.as_u64().next_multiple_of(SECTOR);
        if size > disk.size {
            disk.size = size;
            out.push((name.clone(), disk.clone()));
        }
    }
    out
}

async fn run(d: Arc<Daemon>, g: Growth) {
    let size = bytesize::ByteSize::b(g.disk.size);
    let (action, detail) = match grow(&d, &g).await {
        Ok(()) => {
            tracing::info!(instance = %g.instance, volume = %g.volume, %size, "grew a volume");
            let detail = match g.kind {
                WorkloadKind::Container => size.to_string(),
                WorkloadKind::Vm => {
                    format!("{size}; run `resize2fs` on its device in {}", g.workload)
                }
            };
            ("grown", detail)
        }
        Err(e) => {
            tracing::warn!(
                instance = %g.instance, volume = %g.volume, %size,
                "growing a volume in use: {e:#}"
            );
            (
                "grow-failed",
                format!("to {size}: {e:#}; it grows when {} restarts", g.workload),
            )
        }
    };
    d.events.emit(crate::events::event(
        &g.project,
        "volume",
        g.volume.to_string(),
        Some(&g.workload),
        action,
        Some(detail),
    ));
}

async fn grow(d: &Daemon, g: &Growth) -> Result<()> {
    let dir = d.cfg.instance_dir(&g.instance);
    {
        // One at a time, and not while a snapshot copies the disk.
        let _busy = crate::snapshots::TAKING.lock().await;
        // The VMM would cut the file off. It is larger if a later change was
        // quicker than this one.
        let now = tokio::fs::metadata(&g.disk.path).await?.len();
        if now > g.disk.size {
            return Ok(());
        }
        ownlab_vmm::Api::new(dir.join("api.sock"))
            .resize_disk(&g.disk.serial, g.disk.size)
            .await
            .context("resizing the disk")?;
    }
    if g.kind == WorkloadKind::Vm {
        return Ok(());
    }

    let request = AgentRequest::Grow {
        serial: g.disk.serial.clone(),
        size: g.disk.size,
    };
    let deadline = tokio::time::Instant::now() + GUEST_TIMEOUT;
    let ask = async {
        // It may still be booting, and its agent not be there yet.
        while let Err(e) = agent_listens(&dir).await {
            if tokio::time::Instant::now() + Duration::from_secs(1) > deadline {
                return Err(e);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        crate::instance::ask_agent(&dir, &request).await
    };
    match tokio::time::timeout_at(deadline, ask).await {
        Ok(done) => done.context("growing the filesystem"),
        Err(_) => bail!("the guest did not answer in time"),
    }
}

async fn agent_listens(instance_dir: &std::path::Path) -> Result<()> {
    let vsock = instance_dir.join("vsock.sock");
    ownlab_vmm::vsock_connect(&vsock, ownlab_api::guest::AGENT_PORT)
        .await
        .map(drop)
}

#[cfg(test)]
mod tests {
    use bytesize::ByteSize;
    use ownlab_api::api::Origin;
    use ownlab_api::resource::VolumeSpec;

    use super::*;
    use crate::store::VolumeRecord;

    /// A project with a volume `data` of this size.
    fn project(bytes: u64) -> Project {
        let name: Name = "data".parse().unwrap();
        let rec = VolumeRecord {
            spec: VolumeSpec {
                name: name.clone(),
                size: ByteSize::b(bytes),
                drive: None,
            },
            origin: Origin::Cli,
            database: None,
            from: None,
        };
        let mut project = Project::default();
        project.volumes.insert(name, rec);
        project
    }

    fn attached(size: u64) -> BTreeMap<Name, VolumeDisk> {
        let disk = VolumeDisk {
            serial: "ownlab-vol-0".into(),
            path: "/volumes/p/data.ext4".into(),
            size,
        };
        BTreeMap::from([("data".parse().unwrap(), disk)])
    }

    /// The model is `proofs/Ownlab/Upkeep.lean`.
    #[test]
    fn volumes_grow_as_the_model_says() {
        let vectors = include_str!("../testdata/upkeep.txt").lines();
        for line in vectors.filter(|l| l.starts_with("grow ")) {
            let l: Vec<&str> = line.split(' ').collect();
            let mut attached = attached(l[1].parse().unwrap());
            let project = project(l[2].parse().unwrap());
            let mut grown = || outgrown(&mut attached, &project).first().map(|g| g.1.size);
            assert_eq!(grown(), l[3].parse().ok(), "{line}");
            assert_eq!(grown(), None, "{line}: once");
        }
    }

    #[test]
    fn volumes_outgrow_their_disks_once_per_size() {
        let name: Name = "data".parse().unwrap();
        let mut attached = attached(4096);

        assert_eq!(outgrown(&mut attached, &project(4096)), []);
        // Whole sectors.
        let grown = outgrown(&mut attached, &project(8000));
        assert_eq!(grown.len(), 1);
        assert_eq!(grown[0].1.size, 8192);
        assert_eq!(outgrown(&mut attached, &project(8000)), []);
        // Never smaller, and nothing for a volume that is gone.
        assert_eq!(outgrown(&mut attached, &project(4096)), []);
        assert_eq!(outgrown(&mut attached, &Project::default()), []);
        assert_eq!(attached[&name].size, 8192);
    }
}
