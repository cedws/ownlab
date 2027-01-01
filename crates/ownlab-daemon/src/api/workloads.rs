//! Workloads and their runs.

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use ownlab_api::api::{JobRun, Origin, RunTrigger, WorkloadView};
use ownlab_api::auth::Level;
use ownlab_api::name::Name;
use ownlab_api::policy::Rule;
use ownlab_api::resource::{WorkloadKind, WorkloadSpec};
use ownlab_api::status::InstanceState;

use super::resources::{refuse_if_database, refuse_if_in_policy};
use super::routes::Caller;
use super::{ApiError, ConflictError, D, NotFoundError, R, name};
use crate::daemon::Daemon;
use crate::store::WorkloadRecord;

pub(super) fn view(d: &Daemon, project: &Name, rec: &WorkloadRecord) -> WorkloadView {
    WorkloadView {
        project: project.clone(),
        spec: rec.spec.clone(),
        stopped: rec.stopped,
        asleep: d.sleep.is_asleep(project, &rec.spec.name),
        completed: rec.is_completed(),
        origin: rec.origin,
        database: rec.database.clone(),
        instances: d.instances_of(project, &rec.spec.name),
        next_run: if rec.spec.is_job() && !rec.stopped {
            crate::sched::next_run(d, project, &rec.spec.name)
        } else {
            None
        },
        warnings: {
            let mut w = d.port_warnings(&rec.spec);
            if let Some(e) = d
                .rt()
                .start_errors
                .get(&(project.clone(), rec.spec.name.clone()))
            {
                w.push(format!("a replica cannot start: {e}"));
            }
            if let Some(r) = rec.resume.as_ref().filter(|r| !r.afresh)
                && d.instances_of(project, &rec.spec.name)
                    .iter()
                    .any(|i| i.state == InstanceState::Failed)
            {
                w.push(format!(
                    "it could not start from snapshot `{}` (its logs say why) and is trying \
                     again; `ownlab start {}` boots it without its memory",
                    r.snapshot, rec.spec.name
                ));
            }
            w
        },
    }
}

pub(super) fn load_workload(d: &Daemon, project: &Name, wname: &Name) -> R<WorkloadRecord> {
    d.store
        .load_project(project)?
        .workloads
        .get(wname)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("workload `{wname}`")))
}

pub(super) async fn list_workloads(
    State(d): D,
    Path(project): Path<String>,
) -> R<Json<Vec<WorkloadView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    Ok(Json(
        p.workloads
            .values()
            .map(|w| view(&d, &project, w))
            .collect(),
    ))
}

pub(super) async fn get_workload(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
) -> R<Json<WorkloadView>> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    let rec = load_workload(&d, &project, &wname)?;
    Ok(Json(view(&d, &project, &rec)))
}

/// Say so now, not on the first boot, when a VM's local image is missing.
fn check_vm_image(spec: &WorkloadSpec) -> R<()> {
    if spec.kind == WorkloadKind::Vm
        && !spec.image.starts_with("http://")
        && !spec.image.starts_with("https://")
        && !std::path::Path::new(&spec.image).is_file()
    {
        return Err(ApiError::bad(if spec.image.starts_with('/') {
            format!("no disk image file `{}` on the daemon's host", spec.image)
        } else {
            format!(
                "`{}` is not a disk image: a VM boots a raw or qcow2 cloud disk image, given \
                 as an http(s) URL or the absolute path of a file on the daemon's host, not a \
                 container image",
                spec.image
            )
        }));
    }
    Ok(())
}

/// Booting a file of the host shows what is in it, the daemon's own store
/// included: that takes admin access, unless the workload has that image
/// already.
pub(super) fn check_host_image(
    caller: &Caller,
    spec: &WorkloadSpec,
    current: Option<&WorkloadRecord>,
) -> R<()> {
    let remote = spec.image.starts_with("http://") || spec.image.starts_with("https://");
    if spec.kind != WorkloadKind::Vm
        || remote
        || caller.scope.level >= Level::Admin
        || current.is_some_and(|c| c.spec.kind == spec.kind && c.spec.image == spec.image)
    {
        return Ok(());
    }
    Err(ApiError::forbidden(format!(
        "workload `{}`: booting a VM from a file on the daemon's host takes admin access; \
         use an http(s) URL",
        spec.name
    )))
}

pub(super) async fn create_workload(
    State(d): D,
    Extension(caller): Extension<Caller>,
    Path(project): Path<String>,
    Json(spec): Json<WorkloadSpec>,
) -> R<Json<WorkloadView>> {
    let project = name(&project)?;
    let wname = spec.name.clone();
    check_host_image(&caller, &spec, None)?;
    check_vm_image(&spec)?;
    d.mutate(&project, |p| {
        if p.workloads.contains_key(&spec.name) {
            anyhow::bail!(ConflictError(format!(
                "workload `{}` already exists",
                spec.name
            )));
        }
        p.workloads
            .insert(spec.name.clone(), WorkloadRecord::new(spec, Origin::Cli));
        Ok(())
    })
    .await?;
    let rec = load_workload(&d, &project, &wname)?;
    Ok(Json(view(&d, &project, &rec)))
}

/// Replace a workload's spec, as applying a manifest would: instances are
/// only replaced if the change needs it.
pub(super) async fn update_workload(
    State(d): D,
    Extension(caller): Extension<Caller>,
    Path((project, wname)): Path<(String, String)>,
    Json(spec): Json<WorkloadSpec>,
) -> R<Json<WorkloadView>> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    if spec.name != wname {
        return Err(ApiError::bad("a workload can't be renamed"));
    }
    let old = load_workload(&d, &project, &wname)?;
    check_host_image(&caller, &spec, Some(&old))?;
    if old.spec.image != spec.image {
        check_vm_image(&spec)?;
    }
    let resized = d
        .mutate(&project, |p| {
            let rec = p
                .workloads
                .get_mut(&wname)
                .ok_or_else(|| NotFoundError(format!("workload `{wname}`")))?;
            refuse_if_database(rec.database.as_ref(), "workload", &wname)?;
            if rec.spec.kind != spec.kind {
                anyhow::bail!(ConflictError(format!(
                    "workload `{wname}` is a {}; delete it to make a {} of that name",
                    rec.spec.kind, spec.kind
                )));
            }
            Ok(rec.update(spec, Origin::Cli))
        })
        .await?;
    if resized {
        crate::instance::resize_workload(&d, &project, &wname).await;
    }
    get_workload(State(d), Path((project.to_string(), wname.to_string()))).await
}

pub(super) async fn delete_workload(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
) -> R<StatusCode> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    d.mutate(&project, |p| {
        refuse_if_database(
            p.workloads.get(&wname).and_then(|w| w.database.as_ref()),
            "workload",
            &wname,
        )?;
        let removed = p
            .workloads
            .remove(&wname)
            .ok_or_else(|| NotFoundError(format!("workload `{wname}`")))?;
        refuse_if_in_policy(p, "workload", &removed.spec.name, Rule::names_workload)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn start_workload(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
) -> R<StatusCode> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    d.mutate(&project, |p| {
        let w = p
            .workloads
            .get_mut(&wname)
            .ok_or_else(|| NotFoundError(format!("workload `{wname}`")))?;
        w.stopped = false;
        w.completed = None;
        // Where a snapshot's memory can't be used, this is the way out.
        w.boot_afresh();
        // Forget finished service instances so the reconciler starts fresh
        // ones.
        d.rt().instances.retain(|_, i| {
            !(i.finished
                && i.run_id.is_none()
                && i.status.project == project
                && i.status.workload == wname)
        });
        Ok(())
    })
    .await?;
    crate::sleep::wake(&d, &project, &wname);
    d.reconcile.notify_one();
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn stop_workload(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
) -> R<StatusCode> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    d.mutate(&project, |p| {
        let w = p
            .workloads
            .get_mut(&wname)
            .ok_or_else(|| NotFoundError(format!("workload `{wname}`")))?;
        w.stopped = true;
        Ok(())
    })
    .await?;
    let names: Vec<String> = d
        .rt()
        .instances
        .values()
        .filter(|i| i.live() && i.belongs_to(&project, &wname))
        .map(|i| i.status.name.clone())
        .collect();
    for n in names {
        d.request_stop(&n);
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn runs(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
) -> R<Json<Vec<JobRun>>> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    load_workload(&d, &project, &wname)?;
    Ok(Json(d.store.runs(&project, &wname)?))
}

pub(super) async fn trigger(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
) -> R<Json<JobRun>> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    load_workload(&d, &project, &wname)?;
    Ok(Json(
        crate::sched::start_run(&d, &project, &wname, RunTrigger::Manual)
            .map_err(|e| ApiError::conflict(format!("{e:#}")))?,
    ))
}
