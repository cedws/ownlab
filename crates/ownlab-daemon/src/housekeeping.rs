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

pub async fn run(d: Arc<Daemon>, _: crate::recovery::Recovered) {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// `proofs/Ownlab/Images.lean` is about what this names.
    #[tokio::test]
    async fn everything_in_use_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let d = crate::inner::test_daemon(dir.path());
        let project: ownlab_api::name::Name = "shop".parse().unwrap();
        let spec = |name: &str, kind: &str, image: &str| {
            let spec = serde_json::json!({ "name": name, "kind": kind, "image": image });
            serde_json::from_value::<ownlab_api::resource::WorkloadSpec>(spec).unwrap()
        };
        let snapshot = |spec, digest: Option<&str>| crate::store::SnapshotRecord {
            spec,
            instance: "x-1".into(),
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            volumes: Vec::new(),
            image_digest: digest.map(Into::into),
            host: String::new(),
            addresses: Vec::new(),
            bytes: 0,
            temporary: false,
        };
        let mut p = crate::store::Project::default();
        for w in [
            spec("web", "container", "web:1"),
            spec("vm", "vm", "/vm.img"),
        ] {
            let origin = ownlab_api::api::Origin::Cli;
            let rec = crate::store::WorkloadRecord::new(w, origin);
            p.workloads.insert(rec.spec.name.clone(), rec);
        }
        let old = snapshot(spec("web", "container", "web:0"), Some("sha256:old"));
        p.snapshots.insert("s1".parse().unwrap(), old);
        let old = snapshot(spec("vm", "vm", "https://old"), None);
        p.snapshots.insert("s2".parse().unwrap(), old);
        let none = crate::store::Project::default();
        d.store.save_project(&project, &none, &p).unwrap();
        {
            // Of a workload that is gone, and still stopping.
            let mut i = crate::network::test_instance("job-1", "gone", "job", true);
            i.image_digest = Some("sha256:running".into());
            d.rt().instances.insert("job-1".into(), i);
        }
        // Disks count even if no workload is known to have them.
        let disks = [("shop", "vm", 0), ("shop", "vm", 1), ("other", "lost", 0)];
        let disks = disks.map(|(p, w, slot)| d.cfg.vm_disk(p, w, slot));
        for disk in &disks {
            std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
            std::fs::write(disk, "").unwrap();
        }

        let used = in_use(&d).unwrap();
        for image in ["web:1", "/vm.img", "web:0", "https://old"] {
            assert!(used.images.contains(image), "{image}");
        }
        for digest in ["sha256:old", "sha256:running"] {
            assert!(used.digests.contains(digest), "{digest}");
        }
        let saved = crate::snapshots::Files::of(&d, &project, &"s2".parse().unwrap()).vm_disk();
        for disk in disks.iter().chain([&saved]) {
            assert!(used.vm_disks.contains(disk), "{}", disk.display());
        }
    }
}
