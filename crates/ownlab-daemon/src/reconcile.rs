//! The reconciler: converge running instances toward desired state.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use ownlab_api::name::Name;
use ownlab_api::resource::RestartPolicy;

use crate::daemon::Daemon;
use crate::store::Project;

pub async fn run(d: Arc<Daemon>) {
    loop {
        if d.shutting_down() {
            return;
        }
        // A pass reads the store and the filesystem: keep that blocking work
        // off the async worker threads.
        let pass = tokio::task::spawn_blocking({
            let d = d.clone();
            move || once(&d)
        });
        match pass.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::error!("reconcile: {e:#}"),
            Err(e) => tracing::error!("reconcile pass panicked: {e}"),
        }
        tokio::select! {
            () = d.reconcile.notified() => {}
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}

/// What to do with a replica slot after looking at its latest instance.
enum SlotAction {
    Keep,
    Start { restarts: u32 },
}

fn once(d: &Arc<Daemon>) -> Result<()> {
    let mut projects: BTreeMap<Name, Project> = BTreeMap::new();
    for p in d.store.projects()? {
        projects.insert(p.clone(), d.store.load_project(&p)?);
    }

    let mut to_spawn = Vec::new();
    let mut to_stop = Vec::new();
    let mut completed = Vec::new();
    let mut start_errors = std::collections::HashMap::new();
    {
        let mut rt = d.rt();

        // Instances whose workload is gone: stop, then forget.
        let orphans: Vec<String> = rt
            .instances
            .values()
            .filter(|i| {
                i.orphaned
                    || projects
                        .get(&i.status.project)
                        .is_none_or(|p| !p.workloads.contains_key(&i.status.workload))
            })
            .map(|i| i.status.name.clone())
            .collect();
        for name in orphans {
            if rt.instances[&name].finished {
                rt.instances.remove(&name);
                forget_logs(d, &name);
            } else {
                to_stop.push(name);
            }
        }

        for (pname, project) in &projects {
            for (wname, w) in &project.workloads {
                if w.spec.is_job() {
                    continue;
                }
                let desired = if w.stopped { 0 } else { w.spec.replicas };
                let mine: Vec<String> = rt
                    .instances
                    .values()
                    .filter(|i| i.belongs_to(pname, wname) && i.run_id.is_none())
                    .map(|i| i.status.name.clone())
                    .collect();

                // Slots beyond the desired count (or everything when stopped).
                for name in &mine {
                    let inst = &rt.instances[name];
                    if inst.slot.is_some_and(|s| s >= desired) {
                        if inst.live() {
                            to_stop.push(name.clone());
                        } else if !w.stopped {
                            // Scaled down: forget old slots.
                            rt.instances.remove(name);
                            forget_logs(d, name);
                        }
                    }
                }

                for slot in 0..desired {
                    let current: Vec<String> = mine
                        .iter()
                        .filter(|n| rt.instances.get(*n).is_some_and(|i| i.slot == Some(slot)))
                        .cloned()
                        .collect();
                    // Older generations: stop the live one; it is replaced when finished.
                    if let Some(old) = current.iter().find(|n| {
                        let i = &rt.instances[*n];
                        i.live() && i.generation != w.generation
                    }) {
                        to_stop.push(old.clone());
                        continue;
                    }
                    let action = match current.iter().map(|n| &rt.instances[n]).find(|i| i.live()) {
                        Some(_) => SlotAction::Keep,
                        None => match current
                            .iter()
                            .map(|n| &rt.instances[n])
                            .max_by_key(|i| i.finished_at)
                        {
                            None if w.completed == Some(w.generation) => SlotAction::Keep,
                            None => SlotAction::Start { restarts: 0 },
                            Some(last) if last.generation != w.generation => {
                                SlotAction::Start { restarts: 0 }
                            }
                            // Stopped on purpose (`ownlab stop`, a scale
                            // down), yet the slot is wanted again: the
                            // workload was started (or scaled up) while the
                            // instance was still stopping.
                            Some(last) if last.stop_requested && !last.timed_out => {
                                SlotAction::Start { restarts: 0 }
                            }
                            Some(last) => {
                                let ok = last.status.exit_code == Some(0);
                                let restart = match w.spec.restart {
                                    RestartPolicy::Always => true,
                                    RestartPolicy::OnFailure => !ok,
                                    RestartPolicy::Never => false,
                                };
                                let wait = ownlab_sched::backoff(last.status.restarts);
                                if restart && last.finished_at.is_some_and(|t| t.elapsed() >= wait)
                                {
                                    SlotAction::Start {
                                        restarts: last.status.restarts + 1,
                                    }
                                } else {
                                    if !restart && w.completed != Some(w.generation) {
                                        completed.push((
                                            pname.clone(),
                                            wname.clone(),
                                            w.generation,
                                        ));
                                    }
                                    SlotAction::Keep
                                }
                            }
                        },
                    };
                    if let SlotAction::Start { restarts } = action {
                        if d.shutting_down() {
                            continue;
                        }
                        match Daemon::new_instance(
                            &mut rt,
                            pname,
                            &w.spec,
                            &project.networks,
                            w.generation,
                            Some(slot),
                            None,
                            restarts,
                            &d.cfg.data_dir.join("vms"),
                        ) {
                            Ok(name) => {
                                // Keep the logs of the instances replaced
                                // now (`ownlab logs --previous`), drop older
                                // ones.
                                let mut keep: Vec<String> = Vec::new();
                                for old in &current {
                                    if rt.instances.get(old).is_some_and(|i| i.finished) {
                                        rt.instances.remove(old);
                                        keep.push(old.clone());
                                    }
                                }
                                keep.extend(
                                    rt.instances
                                        .values()
                                        .filter(|i| {
                                            i.status.project == *pname
                                                && i.status.workload == *wname
                                        })
                                        .map(|i| i.status.name.clone()),
                                );
                                prune_logs(d, pname, wname, &keep);
                                to_spawn.push((pname.clone(), name, w.clone()));
                            }
                            Err(e) => {
                                start_errors
                                    .insert((pname.clone(), wname.clone()), format!("{e:#}"));
                            }
                        }
                    }
                }
            }
        }
    }

    {
        // Said once, not every pass; `ownlab ls` shows them too.
        let mut rt = d.rt();
        for (key, e) in &start_errors {
            if rt.start_errors.get(key) != Some(e) {
                tracing::warn!(project = %key.0, workload = %key.1, "cannot start: {e}");
            }
        }
        rt.start_errors = start_errors;
    }

    for (project, workload, generation) in completed {
        d.store.mark_completed(&project, &workload, generation)?;
    }
    for name in to_stop {
        d.request_stop(&name);
    }
    for (project, name, record) in to_spawn {
        tracing::info!(instance = %name, "starting");
        tokio::spawn(crate::instance::run(d.clone(), project, name, record));
    }
    Ok(())
}

/// Remove a workload's instance log directories except `keep`.
fn prune_logs(d: &Daemon, project: &Name, workload: &Name, keep: &[String]) {
    let dir = d
        .cfg
        .data_dir
        .join("logs")
        .join(project.as_str())
        .join(workload.as_str());
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        if !keep.iter().any(|k| e.file_name().to_str() == Some(k)) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Remove the log directory of an instance that is being forgotten.
fn forget_logs(d: &Daemon, name: &str) {
    // Log dirs are <logs>/<project>/<workload>/<instance>; find by name.
    let root = d.cfg.data_dir.join("logs");
    if let Ok(projects) = std::fs::read_dir(&root) {
        for p in projects.flatten() {
            if let Ok(workloads) = std::fs::read_dir(p.path()) {
                for w in workloads.flatten() {
                    let dir = w.path().join(name);
                    if dir.is_dir() {
                        let _ = std::fs::remove_dir_all(dir);
                        return;
                    }
                }
            }
        }
    }
}

/// Stop every instance and wait (bounded) for them to finish.
pub async fn stop_all(d: &Arc<Daemon>) {
    let names: Vec<String> = d
        .rt()
        .instances
        .values()
        .filter(|i| i.live())
        .map(|i| i.status.name.clone())
        .collect();
    for n in &names {
        d.request_stop(n);
    }
    let deadline = Instant::now() + Duration::from_secs(75);
    while Instant::now() < deadline {
        if d.rt().instances.values().all(|i| i.finished) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tracing::warn!("some instances did not stop in time");
}
