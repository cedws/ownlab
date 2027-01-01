//! Scheduled workloads (jobs): cron triggers, concurrency, run history.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ownlab_api::api::{JobRun, RunStatus, RunTrigger};
use ownlab_api::name::Name;
use ownlab_api::resource::ConcurrencyPolicy;
use time::OffsetDateTime;

use crate::daemon::{Daemon, JobState};

const DEFAULT_HISTORY: usize = 10;

pub async fn run(d: Arc<Daemon>, _: crate::recovery::Recovered) {
    loop {
        if d.shutting_down() {
            return;
        }
        // A pass reads the store and the filesystem: keep that blocking work
        // off the async worker threads.
        let pass = tokio::task::spawn_blocking({
            let d = d.clone();
            move || tick(&d)
        });
        match pass.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::error!("scheduler: {e:#}"),
            Err(e) => tracing::error!("scheduler pass panicked: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn schedule_key(spec: &ownlab_api::resource::WorkloadSpec) -> String {
    format!(
        "{}|{}",
        spec.schedule.as_deref().unwrap_or_default(),
        spec.timezone.as_deref().unwrap_or_default()
    )
}

/// How far the clock may go back without schedules being looked at anew:
/// they are by the minute.
const CLOCK_SLACK: i64 = 60;

/// Whether a job is due (`Some(true)`), or its schedule is new, or the clock
/// was set back, so when it runs next is to be found out (`Some(false)`).
pub fn due_at(job: Option<&JobState>, now: i64) -> Option<bool> {
    match job {
        Some(job) if job.next <= now => Some(true),
        Some(job) if now >= job.since.saturating_sub(CLOCK_SLACK) => None,
        _ => Some(false),
    }
}

/// Which of a job's runs, oldest first, are to be forgotten: all but the
/// newest `keep`, and none that is still running.
fn outdated(runs: &[JobRun], keep: usize) -> impl Iterator<Item = &JobRun> {
    let old = &runs[..runs.len().saturating_sub(keep.max(1))];
    old.iter().filter(|r| r.status != RunStatus::Running)
}

fn tick(d: &Arc<Daemon>) -> Result<()> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut due = Vec::new();
    let projects = d.store.all()?;
    {
        let mut rt = d.rt();
        rt.jobs.retain(|(p, w), _| {
            projects
                .get(p)
                .and_then(|p| p.workloads.get(w))
                .is_some_and(|w| w.spec.is_job())
        });
        for (project, w) in projects
            .iter()
            .flat_map(|(n, p)| p.workloads.values().map(move |w| (n, w)))
        {
            let Some(schedule) = &w.spec.schedule else {
                continue;
            };
            let key = (project.clone(), w.spec.name.clone());
            let skey = schedule_key(&w.spec);
            let known = rt.jobs.get(&key).filter(|js| js.key == skey);
            let Some(run) = due_at(known, now) else {
                continue;
            };
            if run && !w.stopped {
                due.push(key.clone());
            }
            // A schedule that never runs (again) mustn't hold up the others.
            let next = ownlab_sched::next_after(schedule, w.spec.timezone.as_deref(), now)
                .unwrap_or(i64::MAX);
            let job = JobState {
                key: skey,
                since: now,
                next,
            };
            rt.jobs.insert(key, job);
        }
    }
    for (project, workload) in due {
        if let Err(e) = start_run(d, &project, &workload, RunTrigger::Schedule) {
            tracing::warn!(%project, %workload, "scheduled run: {e:#}");
        }
    }
    Ok(())
}

/// Next run time of a job, if known.
pub fn next_run(d: &Daemon, project: &Name, workload: &Name) -> Option<OffsetDateTime> {
    let rt = d.rt();
    let js = rt.jobs.get(&(project.clone(), workload.clone()))?;
    OffsetDateTime::from_unix_timestamp(js.next).ok()
}

/// Start a run of a job now. Applies the concurrency policy.
pub fn start_run(
    d: &Arc<Daemon>,
    project: &Name,
    workload: &Name,
    trigger: RunTrigger,
) -> Result<JobRun> {
    let mut run = JobRun {
        id: uuid::Uuid::now_v7().to_string(),
        project: project.clone(),
        workload: workload.clone(),
        instance: None,
        trigger,
        status: RunStatus::Running,
        started_at: OffsetDateTime::now_utc(),
        finished_at: None,
        exit_code: None,
    };

    // Check the concurrency policy and create the instance under one lock,
    // so two triggers at once can't both pass a `forbid` check.
    let (w, started) = {
        let mut rt = d.rt();
        // Nobody would stop it: `reconcile::stop_all` has looked, or is about
        // to, which takes this lock.
        if d.shutting_down() {
            bail!("the daemon is shutting down");
        }
        // Read while nobody can disown instances, as when reconciling.
        let proj = d.store.load_project(project)?;
        let w = proj
            .workloads
            .get(workload)
            .with_context(|| format!("workload `{workload}` not found"))?
            .clone();
        if !w.spec.is_job() {
            bail!("`{workload}` is not a scheduled workload");
        }
        let running: Vec<String> = rt
            .instances
            .values()
            .filter(|i| i.live() && i.belongs_to(project, workload))
            .map(|i| i.status.name.clone())
            .collect();
        let started = if !running.is_empty() && w.spec.concurrency == ConcurrencyPolicy::Forbid {
            None
        } else {
            let name = Daemon::new_instance(
                &mut rt,
                project,
                &w.spec,
                &proj.networks,
                w.generation,
                None,
                Some(run.id.clone()),
                0,
                &d.cfg,
            )?;
            let replaced = if w.spec.concurrency == ConcurrencyPolicy::Replace {
                running
            } else {
                Vec::new()
            };
            Some((name, replaced))
        };
        (w, started)
    };
    let Some((name, replaced)) = started else {
        run.status = RunStatus::Skipped;
        run.finished_at = Some(run.started_at);
        d.store.add_run(&run)?;
        prune_history(d, project, workload, w.spec.history);
        tracing::info!(%project, %workload, "run skipped: previous run still active");
        d.events.emit(crate::events::event(
            project,
            "job",
            run.id.as_str(),
            Some(workload),
            "skipped",
            Some("previous run still active".into()),
        ));
        return Ok(run);
    };
    run.instance = Some(name.clone());
    let added = d.store.add_run(&run).and_then(|added| {
        anyhow::ensure!(added, "`{workload}` was deleted");
        Ok(())
    });
    if let Err(e) = added {
        d.rt().instances.remove(&name);
        return Err(e);
    }
    // The new run waits for replaced runs to release their volumes.
    for n in &replaced {
        d.request_stop(n);
    }
    tracing::info!(%project, %workload, instance = %name, "job run started");
    let history = w.spec.history;
    tokio::spawn(crate::instance::run(d.clone(), project.clone(), name, w));
    prune_history(d, project, workload, history);
    Ok(run)
}

/// Record the outcome of a run.
pub fn finish_run(
    d: &Daemon,
    project: &Name,
    workload: &Name,
    id: &str,
    status: RunStatus,
    exit_code: Option<i32>,
) {
    let Ok(runs) = d.store.runs(project, workload) else {
        return;
    };
    if let Some(mut run) = runs.into_iter().find(|r| r.id == id) {
        run.status = status;
        run.exit_code = exit_code;
        run.finished_at = Some(OffsetDateTime::now_utc());
        if let Err(e) = d.store.update_run(&run) {
            tracing::warn!("saving job run: {e:#}");
        }
    }
}

/// Keep the newest `history` runs (and their instances' records).
fn prune_history(d: &Daemon, project: &Name, workload: &Name, history: Option<u32>) {
    let keep = history.map_or(DEFAULT_HISTORY, |h| h as usize);
    let Ok(runs) = d.store.runs(project, workload) else {
        return;
    };
    for run in outdated(&runs, keep) {
        let _ = d.store.delete_run(run);
        let Some(inst) = &run.instance else {
            continue;
        };
        let forget = {
            let mut rt = d.rt();
            let finished = rt.instances.get(inst).is_some_and(|i| i.finished);
            finished && rt.instances.remove(inst).is_some()
        };
        if forget {
            let _ =
                std::fs::remove_dir_all(d.cfg.log_dir(project.as_str(), workload.as_str(), inst));
        }
    }
}

/// Mark runs left `running` by a previous daemon as failed.
pub fn recover(d: &Daemon) -> Result<()> {
    for (project, p) in d.store.all()? {
        for workload in p.workloads.keys() {
            for mut run in d.store.runs(&project, workload)? {
                if run.status == RunStatus::Running {
                    run.status = RunStatus::Failed;
                    run.finished_at = Some(OffsetDateTime::now_utc());
                    d.store.update_run(&run)?;
                }
            }
        }
    }
    Ok(())
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`).
#[cfg(kani)]
mod verified {
    use super::*;

    /// Of every time and every state: a job runs exactly when its time has
    /// come, and otherwise its schedule is only looked at anew if the clock
    /// went back.
    #[kani::proof]
    fn jobs_are_due_in_time() {
        let job = JobState {
            key: String::new(),
            since: kani::any(),
            next: kani::any(),
        };
        let now: i64 = kani::any();
        let due = due_at(Some(&job), now);
        assert!((due == Some(true)) == (job.next <= now));
        assert!(due != Some(false) || now < job.since);
        assert!(due_at(None, now) == Some(false));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn no_run_starts_once_the_daemon_stops() {
        let dir = tempfile::tempdir().unwrap();
        let d = crate::inner::test_daemon(dir.path());
        let project: Name = "shop".parse().unwrap();
        let spec: ownlab_api::resource::WorkloadSpec = serde_json::from_value(serde_json::json!({
            "name": "job", "kind": "container", "image": "x", "schedule": "@daily",
        }))
        .unwrap();
        let job = spec.name.clone();
        let rec = crate::store::WorkloadRecord::new(spec, ownlab_api::api::Origin::Cli);
        d.mutate(&project, |p| {
            p.workloads.insert(job.clone(), rec);
            Ok(())
        })
        .await
        .unwrap();

        d.shutting_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let run = start_run(&d, &project, &job, RunTrigger::Manual);
        assert!(run.unwrap_err().to_string().contains("shutting down"));
        assert!(d.rt().instances.is_empty());
        assert!(d.store.runs(&project, &job).unwrap().is_empty());
    }

    /// The model is `proofs/Ownlab/Reconcile.lean`.
    #[test]
    fn jobs_are_treated_as_the_model_says() {
        for line in include_str!("../testdata/jobs.txt").lines().skip(2) {
            let l: Vec<&str> = line.split(' ').collect();
            if l[0] == "due" {
                let job = l[1].split_once('/').map(|(since, next)| JobState {
                    key: String::new(),
                    since: since.parse().unwrap(),
                    next: next.parse().unwrap_or(i64::MAX),
                });
                let got = due_at(job.as_ref(), l[2].parse().unwrap());
                assert_eq!(got, l[3].parse().ok(), "{line}");
                continue;
            }
            let runs = l[1].split(',').filter(|r| *r != "none");
            let runs = runs.map(|r| JobRun {
                id: r.trim_end_matches('*').to_owned(),
                project: "p".parse().unwrap(),
                workload: "w".parse().unwrap(),
                instance: None,
                trigger: RunTrigger::Schedule,
                status: if r.ends_with('*') {
                    RunStatus::Running
                } else {
                    RunStatus::Succeeded
                },
                started_at: OffsetDateTime::UNIX_EPOCH,
                finished_at: None,
                exit_code: None,
            });
            let runs: Vec<JobRun> = runs.collect();
            let got = outdated(&runs, l[2].parse().unwrap()).map(|r| r.id.as_str());
            let got: Vec<&str> = got.collect();
            let expected = l[3].split(',').filter(|r| *r != "none");
            assert_eq!(got, expected.collect::<Vec<_>>(), "{line}");
        }
    }
}
