//! Dealing with what the last daemon left behind, which may have stopped at
//! any moment. The model is `proofs/Ownlab/Startup.lean`.

use std::sync::Arc;

use anyhow::Result;

use crate::daemon::Daemon;

/// What the last daemon left has been dealt with. Only [`recover`] says so,
/// and whatever takes requests or starts something has to be given this:
/// what it changes, and the restores, backups and job runs it starts,
/// mustn't be taken for what the last daemon left.
#[derive(Debug, Clone, Copy)]
pub struct Recovered(());

/// Runs before anything else changes what is recorded.
pub async fn recover(d: &Arc<Daemon>) -> Result<Recovered> {
    crate::sched::recover(d)?;
    crate::databases::backup::recover(d)?;
    // First all data goes where the records say that it is, and then
    // databases get back what they had.
    crate::trash::recover(d).await;
    crate::databases::backup::recover_restores(d).await?;
    Ok(Recovered(()))
}

#[cfg(test)]
mod tests {
    use ownlab_api::api::{BackupStatus, JobRun, RunStatus};
    use ownlab_api::name::Name;

    use super::*;

    /// The model is `proofs/Ownlab/Startup.lean`.
    #[tokio::test]
    async fn nothing_is_left_running_as_the_model_says() {
        let dir = tempfile::tempdir().unwrap();
        for (n, line) in include_str!("../testdata/startup.txt")
            .lines()
            .skip(2)
            .enumerate()
        {
            let d = crate::inner::test_daemon(&dir.path().join(n.to_string()));
            let project: Name = "shop".parse().unwrap();
            let job: Name = "job".parse().unwrap();
            let spec = serde_json::json!({ "name": job, "kind": "container", "image": "x" });
            let rec = crate::store::WorkloadRecord::new(
                serde_json::from_value(spec).unwrap(),
                ownlab_api::api::Origin::Cli,
            );
            let mut p = crate::store::Project::default();
            p.workloads.insert(job.clone(), rec);
            let none = crate::store::Project::default();
            d.store.save_project(&project, &none, &p).unwrap();

            let (before, after) = line.split_once(" -> ").unwrap();
            let words = |l: &str| -> Vec<(String, String)> {
                let all = l.split(' ').filter(|w| *w != "none");
                all.map(|w| w.split_once(':').unwrap())
                    .map(|(kind, status)| (kind.to_owned(), status.to_owned()))
                    .collect()
            };
            let partial = |id: &str| {
                crate::databases::backup::dir(&d, &project, id).with_extension("partial")
            };
            let at = "2026-01-01T00:00:00Z";
            for (i, (kind, status)) in words(before).iter().enumerate() {
                let id = format!("{i:03}");
                if kind == "run" {
                    let run = serde_json::json!({
                        "id": id, "project": project, "workload": job, "instance": null,
                        "trigger": "manual", "status": status, "started_at": at,
                        "finished_at": null, "exit_code": null,
                    });
                    let run: JobRun = serde_json::from_value(run).unwrap();
                    assert!(d.store.add_run(&run).unwrap());
                } else {
                    d.store.put_backup(&backup(&id, status)).unwrap();
                    std::fs::create_dir_all(partial(&id)).unwrap();
                }
            }
            recover(&d).await.unwrap();

            let runs = d.store.runs(&project, &job).unwrap();
            let runs = runs.iter().map(|r| {
                assert_ne!(r.status, RunStatus::Running);
                let status = serde_json::to_value(r.status).unwrap();
                (r.id.clone(), format!("run:{}", status.as_str().unwrap()))
            });
            let backups = d.store.all_backups().unwrap();
            let backups = backups.iter().map(|b| {
                assert_ne!(b.status, BackupStatus::Running);
                let status = serde_json::to_value(b.status).unwrap();
                (b.id.clone(), format!("backup:{}", status.as_str().unwrap()))
            });
            let mut got: Vec<(String, String)> = runs.chain(backups).collect();
            got.sort();
            let got: Vec<String> = got.into_iter().map(|(_, s)| s).collect();
            let want: Vec<String> = words(after)
                .iter()
                .map(|(k, s)| format!("{k}:{s}"))
                .collect();
            assert_eq!(got, want, "{line}");
            for (i, (kind, status)) in words(before).iter().enumerate() {
                if kind == "backup" && status == "running" {
                    assert!(!partial(&format!("{i:03}")).exists(), "{line}");
                }
            }
        }
    }

    fn backup(id: &str, status: &str) -> ownlab_api::api::BackupView {
        let b = serde_json::json!({
            "id": id, "project": "shop", "database": "db", "status": status,
            "trigger": "manual", "started_at": "2026-01-01T00:00:00Z",
        });
        serde_json::from_value(b).unwrap()
    }
}
