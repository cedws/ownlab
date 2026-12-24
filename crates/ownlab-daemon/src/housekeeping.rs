//! Hourly cleaning up of what nobody asks to have removed: cached images no
//! workload uses, and uploads clients never finished.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use ownlab_api::resource::WorkloadKind;
use ownlab_image::InUse;

use crate::daemon::Daemon;

/// How long images are kept after their last use.
const IMAGES: Duration = Duration::from_hours(7 * 24);
/// How long an S3 multipart upload may take.
const S3_UPLOADS: Duration = Duration::from_hours(7 * 24);
/// How long a push to the registry may pause.
const REGISTRY_UPLOADS: Duration = Duration::from_hours(24);

pub async fn run(d: Arc<Daemon>) {
    let mut ticks = tokio::time::interval(Duration::from_hours(1));
    loop {
        ticks.tick().await;
        let images = match in_use(&d) {
            Ok(used) => d.images.gc(&used, IMAGES).await,
            Err(e) => Err(e),
        };
        report("unused images", images);
        report("S3 uploads", d.objects.expire_uploads(S3_UPLOADS).await);
        report("snapshot leftovers", crate::snapshots::sweep(&d).await);
        if let Some(registry) = &d.registry {
            let expired = registry.expire_uploads(REGISTRY_UPLOADS).await;
            report("registry uploads", Ok(expired));
        }
    }
}

fn report(what: &str, removed: Result<usize>) {
    match removed {
        Ok(0) => {}
        Ok(n) => tracing::info!("removed {n} old {what}"),
        Err(e) => tracing::warn!("removing old {what}: {e:#}"),
    }
}

/// The images workloads and their instances need.
fn in_use(d: &Daemon) -> Result<InUse> {
    let projects = d.store.all()?;
    let snapshots = || {
        projects
            .iter()
            .flat_map(|(n, p)| p.snapshots.iter().map(move |s| (n, s)))
    };
    let images = projects
        .values()
        .flat_map(|p| p.workloads.values().map(|w| w.spec.image.clone()))
        .chain(snapshots().map(|(_, (_, s))| s.spec.image.clone()))
        .collect();
    let digests = d
        .rt()
        .instances
        .values()
        .filter(|i| i.live())
        .filter_map(|i| i.image_digest.clone())
        .chain(snapshots().filter_map(|(_, (_, s))| s.image_digest.clone()))
        .collect();
    let mut vm_disks = vec![d.cfg.vms_dir()];
    // <project>/<workload>/<slot>.qcow2
    for _ in 0..3 {
        vm_disks = entries(&vm_disks)?;
    }
    vm_disks.retain(|p| p.extension().is_some_and(|e| e == "qcow2"));
    vm_disks.extend(
        snapshots()
            .filter(|(_, (_, s))| s.spec.kind == WorkloadKind::Vm)
            .map(|(project, (name, _))| crate::snapshots::Files::of(d, project, name).vm_disk()),
    );
    Ok(InUse {
        images,
        digests,
        vm_disks,
    })
}

/// What is in `dirs`, as far as they are directories that (still) exist.
fn entries(dirs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let mut out = Vec::new();
    for dir in dirs {
        match std::fs::read_dir(dir) {
            Ok(all) => {
                for e in all {
                    out.push(e?.path());
                }
            }
            Err(e) if matches!(e.kind(), NotFound | NotADirectory) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}
