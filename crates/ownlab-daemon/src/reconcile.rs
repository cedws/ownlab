//! The reconciler: converge running instances toward desired state.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use ownlab_api::name::Name;
use ownlab_api::resource::RestartPolicy;

use crate::daemon::{Daemon, Instance};
use crate::store::WorkloadRecord;

pub async fn run(d: Arc<Daemon>, _: crate::recovery::Recovered) {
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

/// What to do about a replica slot.
#[derive(Debug)]
enum SlotAction<'a> {
    Keep,
    /// An instance of an older generation, which is replaced once it has
    /// finished.
    Stop(&'a Instance),
    Start {
        restarts: u32,
    },
    /// Its instance has finished, and isn't to be restarted.
    Complete(&'a Instance),
}

/// What a workload's slot needs, given the instances it has or had.
fn slot_action<'a>(
    w: &WorkloadRecord,
    slot: u32,
    instances: &[&'a Instance],
    now: Instant,
) -> SlotAction<'a> {
    let mine = || instances.iter().filter(|i| i.slot == Some(slot));
    if let Some(live) = mine().find(|i| i.live()) {
        return if live.generation == w.generation {
            SlotAction::Keep
        } else {
            SlotAction::Stop(live)
        };
    }
    let completed = w.completed.as_ref();
    let completed = completed.is_some_and(|c| c.is(w.generation, slot));
    let Some(last) = mine().max_by_key(|i| i.finished_at) else {
        return if completed {
            SlotAction::Keep
        } else {
            SlotAction::Start { restarts: 0 }
        };
    };
    // One that was stopped on purpose (`ownlab stop`, a scale down), though
    // the slot is wanted again: the workload was started (or scaled up) while
    // the instance was still stopping.
    if last.generation != w.generation || last.stop_requested && !last.timed_out {
        return SlotAction::Start { restarts: 0 };
    }
    let restart = match w.spec.restart {
        RestartPolicy::Always => true,
        RestartPolicy::OnFailure => last.status.exit_code != Some(0),
        RestartPolicy::Never => false,
    };
    if !restart {
        return if completed {
            SlotAction::Keep
        } else {
            SlotAction::Complete(last)
        };
    }
    let wait = ownlab_sched::backoff(last.status.restarts);
    match last.finished_at {
        Some(t) if now.saturating_duration_since(t) >= wait => SlotAction::Start {
            restarts: last.status.restarts.saturating_add(1),
        },
        _ => SlotAction::Keep,
    }
}

/// Which of a workload's instances (not job runs) it has no use for: those
/// beyond the replicas it is to have, all if it is stopped or a job now. The
/// live ones are to stop, and the others to be forgotten.
fn excess<'a>(
    w: &WorkloadRecord,
    instances: &[&'a Instance],
) -> (Vec<&'a Instance>, Vec<&'a Instance>) {
    let desired = desired(w);
    let beyond = instances.iter().copied();
    let beyond = beyond.filter(|i| i.slot.is_none_or(|s| s >= desired));
    let (live, finished) = beyond.partition(|i| i.live());
    // `ownlab ls` shows how those of a stopped workload ended.
    (live, if w.stopped { Vec::new() } else { finished })
}

/// How many replicas a workload is to have.
fn desired(w: &WorkloadRecord) -> u32 {
    if w.stopped || w.spec.is_job() {
        0
    } else {
        w.spec.replicas
    }
}

fn once(d: &Arc<Daemon>) -> Result<()> {
    let projects;
    let mut to_spawn = Vec::new();
    let mut to_stop = Vec::new();
    let mut completed = Vec::new();
    let mut old_logs = Vec::new();
    let mut start_errors = std::collections::HashMap::new();
    let mut fell_asleep = Vec::new();
    let stopping: Vec<String>;
    let now = Instant::now();
    {
        let mut rt = d.rt();
        // Read while nobody can disown instances: one that is started here
        // for a workload that is being deleted is then disowned, too.
        projects = d.store.all()?;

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
                let gone = rt.instances.remove(&name).map(|i| i.status);
                old_logs.extend(gone.map(|s| {
                    d.cfg
                        .log_dir(s.project.as_str(), s.workload.as_str(), &name)
                }));
            } else {
                to_stop.push(name);
            }
        }

        for (pname, project) in &projects {
            for (wname, w) in &project.workloads {
                let mine = rt.instances.values();
                let mine = mine.filter(|i| i.belongs_to(pname, wname) && i.run_id.is_none());
                let mine: Vec<&Instance> = mine.collect();
                let name = |i: &Instance| i.status.name.clone();

                // One that sleeps is as one that was stopped.
                let key = (pname.clone(), wname.clone());
                let pass = d.sleep.pass(&key, w, &mine);
                if pass.fell_asleep {
                    fell_asleep.push(key);
                }
                let sleeping = pass.asleep.then(|| WorkloadRecord {
                    stopped: true,
                    ..w.clone()
                });
                let w = sleeping.as_ref().unwrap_or(w);

                let (live, finished) = excess(w, &mine);
                to_stop.extend(live.into_iter().map(name));
                let forget: Vec<String> = finished.into_iter().map(name).collect();
                old_logs.extend(
                    forget
                        .iter()
                        .map(|n| d.cfg.log_dir(pname.as_str(), wname.as_str(), n)),
                );

                let mut to_start = Vec::new();
                for slot in 0..desired(w) {
                    match slot_action(w, slot, &mine, now) {
                        SlotAction::Keep => {}
                        SlotAction::Stop(old) => to_stop.push(name(old)),
                        SlotAction::Complete(last) => {
                            completed.push((pname.clone(), wname.clone(), slot, name(last)));
                        }
                        SlotAction::Start { restarts } => {
                            let current = mine.iter().filter(|i| i.slot == Some(slot));
                            let current: Vec<String> = current.map(|i| name(i)).collect();
                            to_start.push((slot, restarts, current));
                        }
                    }
                }
                for name in &forget {
                    rt.instances.remove(name);
                }
                for (slot, restarts, current) in to_start {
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
                        &d.cfg,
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
                                        i.status.project == *pname && i.status.workload == *wname
                                    })
                                    .map(|i| i.status.name.clone()),
                            );
                            to_spawn.push((pname.clone(), name, w.clone(), keep));
                        }
                        Err(e) => {
                            start_errors.insert((pname.clone(), wname.clone()), format!("{e:#}"));
                        }
                    }
                }
            }
        }

        // Before anyone else sees the instances: a new connection mustn't get
        // to one that is about to stop.
        to_stop.retain(|name| Daemon::ask_to_stop(&mut rt, name) == Some(true));
        stopping = to_stop;
    }
    for key in &fell_asleep {
        tracing::info!(project = %key.0, workload = %key.1, "asleep: nobody uses it");
        crate::sleep::say(d, key, "asleep");
    }
    for name in &stopping {
        d.say_stopping(name);
    }
    d.sleep
        .retain(|(p, w)| projects.get(p).is_some_and(|p| p.workloads.contains_key(w)));

    crate::grow::check(d, &projects);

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

    // If the store is busy, the next pass does it.
    if !completed.is_empty()
        && let Ok(_guard) = d.write_lock.try_lock()
    {
        for (project, workload, slot, instance) in completed {
            // Not if the workload was changed or started again meanwhile.
            let current = d.rt().instances.get(&instance).map(|i| i.generation);
            if let Some(generation) = current {
                d.store
                    .mark_completed(&project, &workload, generation, slot)?;
            }
        }
    }
    for dir in old_logs {
        let _ = std::fs::remove_dir_all(dir);
    }
    for (project, name, record, keep) in to_spawn {
        prune_logs(d, &project, &record.spec.name, &keep);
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

#[cfg(test)]
mod tests {
    use ownlab_api::api::Origin;

    use super::*;
    use crate::network::test_instance;
    use crate::store::Completed;

    /// The model is `proofs/Ownlab/Reconcile.lean`.
    #[test]
    fn slots_are_treated_as_the_model_says() {
        let start = Instant::now();
        let at = |t: &str| start + Duration::from_secs(t.parse().unwrap());
        let list = |s: &str| -> Vec<String> {
            let all = s.split(',').filter(|s| *s != "none");
            all.map(ToOwned::to_owned).collect()
        };
        let cases = include_str!("../testdata/reconcile.txt").split("case ");
        for case in cases.skip(1) {
            let mut w = None;
            let mut instances = Vec::new();
            let mut now = start;
            for line in case.lines().skip(1) {
                let l: Vec<&str> = line.split(' ').collect();
                let mine: Vec<&Instance> = instances.iter().collect();
                let names = |l: Vec<&Instance>| -> Vec<String> {
                    l.into_iter().map(|i| i.status.name.clone()).collect()
                };
                match l[0] {
                    "workload" => {
                        let mut spec = serde_json::json!({
                            "name": "w", "kind": "container", "image": "i", "replicas": l[2].parse::<u32>().unwrap(),
                            "restart": l[5],
                        });
                        if l[4] == "true" {
                            spec["schedule"] = "* * * * *".into();
                        }
                        let spec = serde_json::from_value(spec).unwrap();
                        let mut rec = WorkloadRecord::new(spec, Origin::Cli);
                        rec.generation = l[1].parse().unwrap();
                        rec.stopped = l[3] == "true";
                        rec.completed = l[6].split_once('/').map(|(generation, slots)| Completed {
                            generation: generation.parse().unwrap(),
                            slots: (slots != "all")
                                .then(|| list(slots).iter().map(|s| s.parse().unwrap()).collect()),
                        });
                        w = Some(rec);
                    }
                    "instance" => {
                        let mut i = test_instance(l[1], "p", "w", false);
                        i.slot = l[2].parse().ok();
                        i.generation = l[3].parse().unwrap();
                        i.finished = l[4] == "false";
                        i.stop_requested = l[5] == "true";
                        i.timed_out = l[6] == "true";
                        i.status.exit_code = Some(i32::from(l[7] == "false"));
                        i.status.restarts = l[8].parse().unwrap();
                        i.finished_at = i.finished.then(|| at(l[9]));
                        instances.push(i);
                    }
                    "now" => now = at(l[1]),
                    "stop" => {
                        let got = names(excess(w.as_ref().unwrap(), &mine).0);
                        assert_eq!(got, list(l[1]), "in case {case}");
                    }
                    "forget" => {
                        let got = names(excess(w.as_ref().unwrap(), &mine).1);
                        assert_eq!(got, list(l[1]), "in case {case}");
                    }
                    "slot" => {
                        let slot = l[1].parse().unwrap();
                        let got = match slot_action(w.as_ref().unwrap(), slot, &mine, now) {
                            SlotAction::Keep => "keep".to_owned(),
                            SlotAction::Stop(i) => format!("stop {}", i.status.name),
                            SlotAction::Start { restarts } => format!("start {restarts}"),
                            SlotAction::Complete(i) => format!("complete {}", i.status.name),
                        };
                        assert_eq!(got, l[2..].join(" "), "slot {slot} in case {case}");
                    }
                    _ => panic!("{line}"),
                }
            }
        }
    }

    #[test]
    fn one_replica_that_is_done_says_nothing_about_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::Store::open(&dir.path().join("db")).unwrap();
        let (p, name): (Name, Name) = ("p".parse().unwrap(), "w".parse().unwrap());
        let spec =
            serde_json::json!({ "name": "w", "kind": "container", "image": "i", "replicas": 2 });
        let spec = serde_json::from_value(spec).unwrap();
        let mut project = crate::store::Project::default();
        let rec = WorkloadRecord::new(spec, Origin::Cli);
        project.workloads.insert(name.clone(), rec);
        store
            .save_project(&p, &crate::store::Project::default(), &project)
            .unwrap();
        let done = |slot| {
            store.mark_completed(&p, &name, 1, slot).unwrap();
            store.load_project(&p).unwrap().workloads[&name].clone()
        };
        let w = done(1);
        let action = |w, slot| slot_action(w, slot, &[], Instant::now());
        assert!(!w.is_completed());
        assert!(matches!(action(&w, 1), SlotAction::Keep));
        assert!(matches!(action(&w, 0), SlotAction::Start { restarts: 0 }));
        assert!(done(0).is_completed());

        // As it was saved before it had the slots.
        let mut old = serde_json::to_value(&w).unwrap();
        old["completed"] = 1.into();
        let old: WorkloadRecord = serde_json::from_value(old).unwrap();
        assert!(old.is_completed());
    }
}
