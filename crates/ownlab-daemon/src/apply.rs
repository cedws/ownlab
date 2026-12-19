//! Declarative apply: diff a manifest against desired state and converge.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use ownlab_api::Manifest;
use ownlab_api::api::{ApplyRequest, ApplyResponse, Origin};
use ownlab_api::name::Name;
use ownlab_api::status::{ChangeAction, PlannedChange, ResourceKind};
use serde::Serialize;
use time::OffsetDateTime;

use crate::daemon::{DEFAULT_NETWORK, Daemon};
use crate::store::{
    BucketRecord, DatabaseRecord, NetworkRecord, Project, SecretRecord, VolumeRecord,
    WorkloadRecord,
};

/// Field-level differences between two serializable values.
fn field_diff<T: Serialize>(old: &T, new: &T) -> Vec<String> {
    let (Ok(serde_json::Value::Object(a)), Ok(serde_json::Value::Object(b))) =
        (serde_json::to_value(old), serde_json::to_value(new))
    else {
        return vec!["changed".into()];
    };
    let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter(|k| a.get(*k) != b.get(*k))
        .map(|k| {
            let (old, new) = excerpt(a.get(k), b.get(k));
            format!("{k}: {old} -> {new}")
        })
        .collect()
}

/// Render two values for a diff line; long values are cut down to the
/// region around their first difference.
fn excerpt(a: Option<&serde_json::Value>, b: Option<&serde_json::Value>) -> (String, String) {
    const MAX: usize = 60;
    let render =
        |v: Option<&serde_json::Value>| v.map_or_else(|| "(unset)".to_owned(), ToString::to_string);
    let (a, b) = (render(a), render(b));
    if a.len() <= MAX && b.len() <= MAX {
        return (a, b);
    }
    let first_diff = a
        .bytes()
        .zip(b.bytes())
        .position(|(x, y)| x != y)
        .unwrap_or(a.len().min(b.len()));
    let cut = |s: &str| {
        let start = s.floor_char_boundary(first_diff.saturating_sub(20));
        let end = s.floor_char_boundary((start + MAX).min(s.len()));
        format!(
            "{}{}{}",
            if start > 0 { "…" } else { "" },
            &s[start..end],
            if end < s.len() { "…" } else { "" }
        )
    };
    (cut(&a), cut(&b))
}

fn diff_map<R, S: Serialize + PartialEq>(
    kind: ResourceKind,
    old: &BTreeMap<Name, R>,
    new: &BTreeMap<Name, S>,
    spec: impl Fn(&R) -> &S,
    prune: bool,
    keep: impl Fn(&Name) -> bool,
    changes: &mut Vec<PlannedChange>,
) {
    for (name, s) in new {
        match old.get(name) {
            None => changes.push(PlannedChange {
                kind,
                name: name.clone(),
                action: ChangeAction::Create,
                details: vec![],
            }),
            Some(r) if spec(r) != s => changes.push(PlannedChange {
                kind,
                name: name.clone(),
                action: ChangeAction::Update,
                details: field_diff(spec(r), s),
            }),
            Some(_) => {}
        }
    }
    if prune {
        for name in old.keys() {
            if !new.contains_key(name) && !keep(name) {
                changes.push(PlannedChange {
                    kind,
                    name: name.clone(),
                    action: ChangeAction::Delete,
                    details: vec![],
                });
            }
        }
    }
}

/// Fill in what the daemon would add on its own, so an unchanged file
/// produces an empty diff.
fn normalize_manifest(m: &mut Manifest) {
    let default: Name = DEFAULT_NETWORK.parse().expect("valid");
    let mut needs = false;
    for w in &mut m.workloads {
        if w.networks.is_empty() {
            w.networks.push(default.clone());
            needs = true;
        }
    }
    // A database without networks joins the default one (its workload gets
    // it in `Daemon::normalize`).
    needs |= m.databases.iter().any(|db| db.networks.is_empty());
    if needs && !m.networks.iter().any(|n| n.name == default) {
        m.networks.push(ownlab_api::resource::NetworkSpec {
            name: default,
            subnet: None,
            policy: ownlab_api::resource::NetworkPolicy::Isolated,
        });
    }
}

pub async fn apply(d: &std::sync::Arc<Daemon>, mut req: ApplyRequest) -> Result<ApplyResponse> {
    normalize_manifest(&mut req.manifest);
    if let Err(errs) = req.manifest.validate() {
        bail!(ownlab_api::Error::Invalid(errs));
    }
    let m = &req.manifest;
    let project = m.project.clone();
    let guard = d.write_lock.lock().await;
    let old = d.store.load_project(&project)?;

    // Plan.
    let mut changes = Vec::new();
    let nets: BTreeMap<Name, _> = m
        .networks
        .iter()
        .map(|n| (n.name.clone(), n.clone()))
        .collect();
    let vols: BTreeMap<Name, _> = m
        .volumes
        .iter()
        .map(|n| (n.name.clone(), n.clone()))
        .collect();
    let bkts: BTreeMap<Name, _> = m
        .buckets
        .iter()
        .map(|n| (n.name.clone(), n.clone()))
        .collect();
    let wls: BTreeMap<Name, _> = m
        .workloads
        .iter()
        .map(|n| (n.name.clone(), n.clone()))
        .collect();
    let dbs: BTreeMap<Name, _> = m
        .databases
        .iter()
        .map(|n| (n.name.clone(), n.clone()))
        .collect();
    let never = |_: &Name| false;
    // What databases made comes and goes with them.
    let db_volume = |n: &Name| old.volumes.get(n).is_some_and(|v| v.database.is_some());
    diff_map(
        ResourceKind::Network,
        &old.networks,
        &nets,
        |r| &r.spec,
        req.prune,
        never,
        &mut changes,
    );
    diff_map(
        ResourceKind::Volume,
        &old.volumes,
        &vols,
        |r| &r.spec,
        req.prune,
        db_volume,
        &mut changes,
    );
    diff_map(
        ResourceKind::Bucket,
        &old.buckets,
        &bkts,
        |r| &r.spec,
        req.prune,
        never,
        &mut changes,
    );

    // Secrets compare values, which are never shown.
    for s in &m.secrets {
        match (old.secrets.get(&s.name), req.secrets.get(&s.name)) {
            (None, Some(_)) => changes.push(PlannedChange {
                kind: ResourceKind::Secret,
                name: s.name.clone(),
                action: ChangeAction::Create,
                details: vec![],
            }),
            (None, None) => match &s.from_env {
                Some(var) => bail!(
                    "secret `{}`: environment variable `{var}` is not set (it is read by \
                     `ownlab apply`, and the daemon has no value yet)",
                    s.name
                ),
                None => bail!(
                    "secret `{}` has no value (set it with `from_env`/`from_file`, or \
                     `ownlab secret set`)",
                    s.name
                ),
            },
            (Some(o), Some(v)) if o.value != *v => changes.push(PlannedChange {
                kind: ResourceKind::Secret,
                name: s.name.clone(),
                action: ChangeAction::Update,
                details: vec!["value changed".into()],
            }),
            _ => {}
        }
    }
    if req.prune {
        for (name, rec) in &old.secrets {
            if rec.database.is_none() && !m.secrets.iter().any(|s| s.name == *name) {
                changes.push(PlannedChange {
                    kind: ResourceKind::Secret,
                    name: name.clone(),
                    action: ChangeAction::Delete,
                    details: vec![],
                });
            }
        }
    }

    for (name, spec) in &wls {
        match old.workloads.get(name) {
            None => changes.push(PlannedChange {
                kind: ResourceKind::Workload,
                name: name.clone(),
                action: ChangeAction::Create,
                details: vec![],
            }),
            Some(r) if r.spec.kind != spec.kind => changes.push(PlannedChange {
                kind: ResourceKind::Workload,
                name: name.clone(),
                action: ChangeAction::Replace,
                details: vec![format!("kind: {} -> {}", r.spec.kind, spec.kind)],
            }),
            Some(r) if r.spec != *spec => changes.push(PlannedChange {
                kind: ResourceKind::Workload,
                name: name.clone(),
                action: ChangeAction::Update,
                details: field_diff(&r.spec, spec),
            }),
            Some(_) => {}
        }
    }
    diff_map(
        ResourceKind::Database,
        &old.databases,
        &dbs,
        |r| &r.spec,
        req.prune,
        never,
        &mut changes,
    );
    for c in &mut changes {
        if c.kind != ResourceKind::Database {
            continue;
        }
        match c.action {
            ChangeAction::Update => {
                let (o, n) = (&old.databases[&c.name].spec, &dbs[&c.name]);
                if !o.same_runtime(n) {
                    c.details.push("restarts the database server".into());
                }
            }
            ChangeAction::Delete => c.details.push(format!(
                "its data is kept in the trash (`ownlab volume restore`), its backups are kept \
                 (`ownlab db backup ls {}`)",
                c.name
            )),
            _ => {}
        }
    }
    if req.prune {
        for (name, rec) in &old.workloads {
            if rec.database.is_none() && !wls.contains_key(name) {
                changes.push(PlannedChange {
                    kind: ResourceKind::Workload,
                    name: name.clone(),
                    action: ChangeAction::Delete,
                    details: vec![],
                });
            }
        }
    }

    // Volumes and buckets are never deleted outright: their data goes to
    // the trash.
    for c in &mut changes {
        if c.action == ChangeAction::Delete
            && matches!(c.kind, ResourceKind::Volume | ResourceKind::Bucket)
        {
            c.details.push(format!(
                "kept in the trash with its data (`ownlab {kind} restore {name}` brings it back, \
                 `ownlab {kind} purge {name}` deletes it)",
                kind = c.kind,
                name = c.name
            ));
        }
    }

    if req.dry_run || changes.is_empty() {
        return Ok(ApplyResponse {
            changes,
            applied: false,
        });
    }

    // Build the new state.
    let mut new = if req.prune {
        Project {
            // Pruning applies to resources, never to what is already in the
            // trash, nor directly to what databases made (that goes with
            // its database).
            trash: old.trash.clone(),
            workloads: old
                .workloads
                .iter()
                .filter(|(_, r)| r.database.is_some())
                .map(|(n, r)| (n.clone(), r.clone()))
                .collect(),
            volumes: old
                .volumes
                .iter()
                .filter(|(_, r)| r.database.is_some())
                .map(|(n, r)| (n.clone(), r.clone()))
                .collect(),
            secrets: old
                .secrets
                .iter()
                .filter(|(_, r)| r.database.is_some())
                .map(|(n, r)| (n.clone(), r.clone()))
                .collect(),
            ..Project::default()
        }
    } else {
        old.clone()
    };
    if req.prune {
        new.databases.clear();
    }
    for db in &m.databases {
        new.databases.insert(
            db.name.clone(),
            DatabaseRecord {
                spec: db.clone(),
                origin: Origin::Apply,
            },
        );
    }
    for n in &m.networks {
        let subnet = old
            .networks
            .get(&n.name)
            .filter(|r| r.spec.subnet == n.subnet)
            .map(|r| r.subnet)
            .unwrap_or_default();
        new.networks.insert(
            n.name.clone(),
            NetworkRecord {
                spec: n.clone(),
                subnet,
                origin: Origin::Apply,
            },
        );
    }
    for v in &m.volumes {
        new.volumes.insert(
            v.name.clone(),
            VolumeRecord {
                spec: v.clone(),
                origin: Origin::Apply,
                database: None,
            },
        );
    }
    for b in &m.buckets {
        new.buckets.insert(
            b.name.clone(),
            BucketRecord {
                spec: b.clone(),
                origin: Origin::Apply,
            },
        );
    }
    for s in &m.secrets {
        let rec = match (old.secrets.get(&s.name), req.secrets.get(&s.name)) {
            (Some(o), Some(v)) if o.value == *v => o.clone(),
            (_, Some(v)) => SecretRecord {
                value: v.clone(),
                updated_at: OffsetDateTime::now_utc(),
                origin: Origin::Apply,
                database: None,
            },
            (Some(o), None) => o.clone(),
            (None, None) => unreachable!("checked above"),
        };
        new.secrets.insert(s.name.clone(), rec);
    }
    let mut resized = Vec::new();
    for w in &m.workloads {
        let rec = match old.workloads.get(&w.name) {
            Some(r) if r.spec == *w => WorkloadRecord {
                origin: Origin::Apply,
                ..r.clone()
            },
            // Policy-only changes apply to running instances in place.
            Some(r) if r.spec.same_runtime(w) => WorkloadRecord {
                spec: w.clone(),
                origin: Origin::Apply,
                ..r.clone()
            },
            // So do size changes: running instances are resized live (or
            // replaced if they can't be; see `resize_workload`).
            Some(r) if r.spec.same_except_size(w) => {
                resized.push(w.name.clone());
                WorkloadRecord {
                    spec: w.clone(),
                    origin: Origin::Apply,
                    ..r.clone()
                }
            }
            Some(r) => WorkloadRecord {
                spec: w.clone(),
                stopped: r.stopped,
                origin: Origin::Apply,
                generation: r.generation + 1,
                completed: None,
                database: None,
            },
            None => WorkloadRecord {
                spec: w.clone(),
                stopped: false,
                origin: Origin::Apply,
                generation: 1,
                completed: None,
                database: None,
            },
        };
        new.workloads.insert(w.name.clone(), rec);
    }
    // Databases' records first, so the volumes of deleted ones go to the
    // trash with the others.
    crate::databases::materialize(&mut new)?;
    let trashed = crate::trash::take_removed(&old, &mut new, Origin::Apply);
    d.normalize(&project, &mut new)?;
    d.check_change(&project, &old, &new)?;

    // Side effects on storage before committing.
    for name in new.buckets.keys() {
        if !old.buckets.contains_key(name) {
            d.objects
                .create_bucket(project.as_str(), name.as_str())
                .await?;
        }
    }
    d.store.save_project(&project, &old, &new)?;
    for e in crate::events::changes(&project, &old, &new) {
        d.events.emit(e);
    }
    for id in &trashed {
        crate::trash::move_data(d, &project, id, &new.trash[id]).await?;
    }
    let deleted: Vec<&Name> = old
        .workloads
        .keys()
        .filter(|n| !new.workloads.contains_key(*n))
        .collect();
    drop(guard);
    for name in deleted {
        crate::api::workload_deleted(d, &project, name)?;
    }
    d.reconcile.notify_one();
    crate::network::refresh(d).await;
    for name in &resized {
        crate::instance::resize_workload(d, &project, name).await;
    }
    Ok(ApplyResponse {
        changes,
        applied: true,
    })
}
