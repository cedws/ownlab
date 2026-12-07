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

pub async fn run(d: Arc<Daemon>) {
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

fn tick(d: &Arc<Daemon>) -> Result<()> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut due = Vec::new();
    {
        let workloads = d.store.all_workloads()?;
        let mut rt = d.rt();
        rt.jobs.retain(|(p, w), _| {
            workloads
                .iter()
                .any(|(wp, r)| wp == p && r.spec.name == *w && r.spec.is_job())
        });
        for (project, w) in workloads {
            let Some(schedule) = &w.spec.schedule else {
                continue;
            };
            let key = (project.clone(), w.spec.name.clone());
            let skey = schedule_key(&w.spec);
            let entry = rt.jobs.get(&key).cloned();
            match entry {
                Some(js) if js.key == skey => {
                    if js.next <= now {
                        let next =
                            ownlab_sched::next_after(schedule, w.spec.timezone.as_deref(), now)?;
                        rt.jobs.insert(key, JobState { key: skey, next });
                        if !w.stopped {
                            due.push((project, w.spec.name.clone()));
                        }
                    }
                }
                _ => {
                    let next = ownlab_sched::next_after(schedule, w.spec.timezone.as_deref(), now)?;
                    rt.jobs.insert(key, JobState { key: skey, next });
                }
            }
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
    let proj = d.store.load_project(project)?;
    let w = proj
        .workloads
        .get(workload)
        .with_context(|| format!("workload `{workload}` not found"))?
        .clone();
    if !w.spec.is_job() {
        bail!("`{workload}` is not a scheduled workload");
    }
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
    let started = {
        let mut rt = d.rt();
        let running: Vec<String> = rt
            .instances
            .values()
            .filter(|i| i.live() && i.status.project == *project && i.status.workload == *workload)
            .map(|i| i.status.name.clone())
            .collect();
        if !running.is_empty() && w.spec.concurrency == ConcurrencyPolicy::Forbid {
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
                &d.cfg.data_dir.join("vms"),
            )?;
            let replaced = if w.spec.concurrency == ConcurrencyPolicy::Replace {
                running
            } else {
                Vec::new()
            };
            Some((name, replaced))
        }
    };
    let Some((name, replaced)) = started else {
        run.status = RunStatus::Skipped;
        run.finished_at = Some(run.started_at);
        d.store.put_run(&run)?;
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
    // The new run waits for replaced runs to release their volumes.
    for n in &replaced {
        d.request_stop(n);
    }
    run.instance = Some(name.clone());
    d.store.put_run(&run)?;
    tracing::info!(%project, %workload, instance = %name, "job run started");
    tokio::spawn(crate::instance::run(d.clone(), project.clone(), name, w));
    prune_history(d, project, workload, w_history(d, project, workload));
    Ok(run)
}

fn w_history(d: &Daemon, project: &Name, workload: &Name) -> Option<u32> {
    d.store
        .load_project(project)
        .ok()?
        .workloads
        .get(workload)?
        .spec
        .history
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
        if let Err(e) = d.store.put_run(&run) {
            tracing::warn!("saving job run: {e:#}");
        }
    }
}

/// Keep the newest `history` runs (and their instances' records).
fn prune_history(d: &Daemon, project: &Name, workload: &Name, history: Option<u32>) {
    let keep = history.map_or(DEFAULT_HISTORY, |h| h as usize).max(1);
    let Ok(runs) = d.store.runs(project, workload) else {
        return;
    };
    if runs.len() <= keep {
        return;
    }
    let mut rt = d.rt();
    for run in &runs[..runs.len() - keep] {
        if run.status == RunStatus::Running {
            continue;
        }
        let _ = d.store.delete_run(run);
        if let Some(inst) = &run.instance
            && rt.instances.get(inst).is_some_and(|i| i.finished)
        {
            rt.instances.remove(inst);
            let _ =
                std::fs::remove_dir_all(d.cfg.log_dir(project.as_str(), workload.as_str(), inst));
        }
    }
}

/// Mark runs left `running` by a previous daemon as failed.
pub fn recover(d: &Daemon) -> Result<()> {
    for (project, w) in d.store.all_workloads()? {
        for mut run in d.store.runs(&project, &w.spec.name)? {
            if run.status == RunStatus::Running {
                run.status = RunStatus::Failed;
                run.finished_at = Some(OffsetDateTime::now_utc());
                d.store.put_run(&run)?;
            }
        }
    }
    Ok(())
}
