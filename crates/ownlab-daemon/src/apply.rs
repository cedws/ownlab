//! Declarative apply: diff a manifest against desired state and converge.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use ownlab_api::api::{ApplyRequest, ApplyResponse, Origin};
use ownlab_api::name::Name;
use ownlab_api::status::{ChangeAction, PlannedChange, ResourceKind};
use serde::Serialize;
use time::OffsetDateTime;

use crate::daemon::Daemon;
use crate::store::{
    BucketRecord, DatabaseRecord, PolicyRecord, Project, SecretRecord, VolumeRecord, WorkloadRecord,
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

/// Lines removed (`-`) and added (`+`) between two texts, ignoring blank
/// lines and comments' positions.
fn line_diff(old: &str, new: &str) -> Vec<String> {
    let lines = |s: &str| -> Vec<String> {
        s.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let (a, b) = (lines(old), lines(new));
    let mut out: Vec<String> = a
        .iter()
        .filter(|l| !b.contains(l))
        .map(|l| format!("- {l}"))
        .collect();
    out.extend(
        b.iter()
            .filter(|l| !a.contains(l))
            .map(|l| format!("+ {l}")),
    );
    if out.is_empty() {
        out.push("layout or comments changed".into());
    }
    out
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

fn diff_map<S: Serialize + PartialEq>(
    kind: ResourceKind,
    old: &BTreeMap<&Name, &S>,
    new: &BTreeMap<&Name, &S>,
    prune: bool,
    changes: &mut Vec<PlannedChange>,
) {
    for (name, s) in new {
        match old.get(name) {
            None => changes.push(change(kind, name, ChangeAction::Create, vec![])),
            Some(o) if o != s => {
                changes.push(change(kind, name, ChangeAction::Update, field_diff(o, s)));
            }
            Some(_) => {}
        }
    }
    if prune {
        for name in old.keys().filter(|n| !new.contains_key(*n)) {
            changes.push(change(kind, name, ChangeAction::Delete, vec![]));
        }
    }
}

fn change(
    kind: ResourceKind,
    name: &Name,
    action: ChangeAction,
    details: Vec<String>,
) -> PlannedChange {
    PlannedChange {
        kind,
        name: name.clone(),
        action,
        details,
    }
}

/// The project's policy once the manifest is applied. A partial manifest
/// without one keeps it.
fn policy<'a>(old: &'a Project, req: &'a ApplyRequest) -> &'a str {
    if req.manifest.policy.is_empty() && !req.prune {
        &old.policy.source
    } else {
        &req.manifest.policy
    }
}

/// The secret `name`, if there is one that stays: a database's goes with it.
fn kept_secret<'a>(old: &'a Project, req: &ApplyRequest, name: &Name) -> Option<&'a SecretRecord> {
    let stays = |db: &Name| {
        req.manifest.databases.iter().any(|d| d.name == *db)
            || !req.prune && old.databases.contains_key(db)
    };
    let secret = old.secrets.get(name)?;
    secret.database.as_ref().is_none_or(stays).then_some(secret)
}

/// What applying the manifest changes, as far as it says so itself: what
/// databases make comes and goes with them, so a resource that is replaced by
/// a database's of the same name is deleted, and the other way round.
fn plan(old: &Project, req: &ApplyRequest) -> Result<Vec<PlannedChange>> {
    let m = &req.manifest;
    let mut changes = Vec::new();
    let policy = policy(old, req);
    if policy != old.policy.source {
        changes.push(change(
            ResourceKind::Policy,
            &m.project,
            ChangeAction::Update,
            line_diff(&old.policy.source, policy),
        ));
    }
    let volumes = old.volumes.iter().filter(|(_, r)| r.database.is_none());
    diff_map(
        ResourceKind::Volume,
        &volumes.map(|(n, r)| (n, &r.spec)).collect(),
        &m.volumes.iter().map(|v| (&v.name, v)).collect(),
        req.prune,
        &mut changes,
    );
    diff_map(
        ResourceKind::Bucket,
        &old.buckets.iter().map(|(n, r)| (n, &r.spec)).collect(),
        &m.buckets.iter().map(|b| (&b.name, b)).collect(),
        req.prune,
        &mut changes,
    );

    // Secrets compare values, which are never shown.
    for s in &m.secrets {
        match (kept_secret(old, req, &s.name), req.secrets.get(&s.name)) {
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

    let workloads = old.workloads.iter().filter(|(_, r)| r.database.is_none());
    let workloads: BTreeMap<_, _> = workloads.collect();
    let wls: BTreeMap<_, _> = m.workloads.iter().map(|w| (&w.name, w)).collect();
    for (name, spec) in &wls {
        match workloads.get(name) {
            None => changes.push(PlannedChange {
                kind: ResourceKind::Workload,
                name: (*name).clone(),
                action: ChangeAction::Create,
                details: vec![],
            }),
            Some(r) if r.spec.kind != spec.kind => changes.push(PlannedChange {
                kind: ResourceKind::Workload,
                name: (*name).clone(),
                action: ChangeAction::Replace,
                details: vec![format!("kind: {} -> {}", r.spec.kind, spec.kind)],
            }),
            Some(r) if r.spec.declared() != **spec => changes.push(PlannedChange {
                kind: ResourceKind::Workload,
                name: (*name).clone(),
                action: ChangeAction::Update,
                details: field_diff(&r.spec, *spec),
            }),
            Some(_) => {}
        }
    }
    let dbs: BTreeMap<_, _> = m.databases.iter().map(|d| (&d.name, d)).collect();
    diff_map(
        ResourceKind::Database,
        &old.databases.iter().map(|(n, r)| (n, &r.spec)).collect(),
        &dbs,
        req.prune,
        &mut changes,
    );
    for c in &mut changes {
        if c.kind != ResourceKind::Database {
            continue;
        }
        match c.action {
            ChangeAction::Update => {
                let (o, n) = (&old.databases[&c.name].spec, dbs[&c.name]);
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
        for name in workloads.keys() {
            if !wls.contains_key(name) {
                changes.push(PlannedChange {
                    kind: ResourceKind::Workload,
                    name: (*name).clone(),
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

    Ok(changes)
}

/// The project as the manifest has it, and the workloads whose instances are
/// to be resized.
fn desired(project: &Name, old: &Project, req: &ApplyRequest) -> Result<(Project, Vec<Name>)> {
    let m = &req.manifest;
    let mut new = Project::clone(old);
    if req.prune {
        // Of what a manifest has, not of the rest, such as snapshots and what
        // is in the trash. What databases made goes with them, below.
        new.workloads
            .retain(|n, r| r.database.is_some() || m.workloads.iter().any(|w| w.name == *n));
        new.volumes.retain(|_, r| r.database.is_some());
        new.secrets.retain(|_, r| r.database.is_some());
        new.buckets.clear();
        new.databases.clear();
    }
    for db in &m.databases {
        new.databases.insert(
            db.name.clone(),
            DatabaseRecord {
                spec: db.clone(),
                origin: Origin::Apply,
                restoring: old
                    .databases
                    .get(&db.name)
                    .and_then(|r| r.restoring.clone()),
            },
        );
    }
    new.policy = PolicyRecord {
        source: policy(old, req).to_owned(),
        origin: Origin::Apply,
    };
    for v in &m.volumes {
        let same = old.volumes.get(&v.name).filter(|r| r.database.is_none());
        new.volumes.insert(
            v.name.clone(),
            VolumeRecord {
                spec: v.clone(),
                origin: Origin::Apply,
                database: None,
                from: same.and_then(|r| r.from.clone()),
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
        let rec = match (kept_secret(old, req, &s.name), req.secrets.get(&s.name)) {
            (Some(o), Some(v)) if o.value == *v => o.clone(),
            (_, Some(v)) => SecretRecord {
                value: v.clone(),
                updated_at: OffsetDateTime::now_utc(),
                origin: Origin::Apply,
                database: None,
            },
            (Some(o), None) => o.clone(),
            (None, None) => bail!("secret `{}` has no value", s.name),
        };
        new.secrets.insert(s.name.clone(), rec);
    }
    let mut resized = Vec::new();
    for w in &m.workloads {
        match new
            .workloads
            .get_mut(&w.name)
            .filter(|r| r.database.is_none())
        {
            Some(r) => {
                if r.update(w.clone(), Origin::Apply) {
                    resized.push(w.name.clone());
                }
            }
            None => {
                new.workloads.insert(
                    w.name.clone(),
                    WorkloadRecord::new(w.clone(), Origin::Apply),
                );
            }
        }
    }
    // Databases' records first, so the volumes of deleted ones go to the
    // trash with the others.
    crate::databases::materialize(project, &mut new)?;
    crate::trash::take_removed(old, &mut new, Origin::Apply);
    Ok((new, resized))
}

pub async fn apply(d: &std::sync::Arc<Daemon>, req: ApplyRequest) -> Result<ApplyResponse> {
    if let Err(errs) = req.manifest.validate() {
        bail!(ownlab_api::Error::Invalid(errs));
    }
    let project = req.manifest.project.clone();
    let guard = d.write_lock.lock().await;
    let old = d.store.load_project(&project)?;
    let changes = plan(&old, &req)?;
    let (new, resized) = desired(&project, &old, &req)?;
    if req.dry_run || changes.is_empty() {
        return Ok(ApplyResponse {
            changes,
            applied: false,
        });
    }
    d.commit(&project, &old, new).await?;
    drop(guard);
    for name in &resized {
        crate::instance::resize_workload(d, &project, name).await;
    }
    Ok(ApplyResponse {
        changes,
        applied: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SnapshotRecord;

    fn request(toml: &str) -> ApplyRequest {
        ApplyRequest {
            manifest: ownlab_api::manifest::Manifest::from_toml(toml).unwrap(),
            secrets: BTreeMap::new(),
            prune: true,
            dry_run: false,
        }
    }

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// `<kind>/<name>=<value>`, as the vectors have them.
    fn items(text: &str) -> impl Iterator<Item = (&str, &str, &str)> {
        text.split(',').filter(|t| *t != "none").map(|t| {
            let (kind, rest) = t.split_once('/').unwrap();
            let (name, value) = rest.split_once('=').unwrap();
            (kind, name, value)
        })
    }

    /// The manifest of `text`, and the values of its secrets.
    fn manifest(text: &str) -> (ownlab_api::manifest::Manifest, BTreeMap<Name, String>) {
        let mut m = ownlab_api::manifest::Manifest::empty(n("p"));
        let mut values = BTreeMap::new();
        for (kind, name, value) in items(text).filter(|i| i.2 != "made") {
            let gib = format!("{value}Gi");
            match kind {
                "workload" => {
                    let cpus: u32 = value.parse().unwrap();
                    m.workloads.push(from_json(serde_json::json!({
                        "name": name, "kind": "container", "image": "alpine", "cpus": cpus,
                    })));
                }
                "volume" => m
                    .volumes
                    .push(from_json(serde_json::json!({ "name": name, "size": gib }))),
                "bucket" => m
                    .buckets
                    .push(from_json(serde_json::json!({ "name": name, "quota": gib }))),
                "database" => m.databases.push(from_json(
                    serde_json::json!({ "name": name, "storage": gib }),
                )),
                "secret" => {
                    m.secrets
                        .push(from_json(serde_json::json!({ "name": name })));
                    if value != "-" {
                        values.insert(n(name), value.to_owned());
                    }
                }
                _ => panic!("{kind}"),
            }
        }
        (m, values)
    }

    fn from_json<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> T {
        serde_json::from_value(v).unwrap()
    }

    /// What there is, as the vectors have it.
    fn text(p: &Project) -> String {
        let gib = |s: bytesize::ByteSize| (s.as_u64() >> 30).to_string();
        let or_made = |db: &Option<Name>, value: String| match db {
            Some(_) => "made".to_owned(),
            None => value,
        };
        let mut out = Vec::new();
        for (name, r) in &p.workloads {
            let value = or_made(&r.database, r.spec.cpus.to_string());
            out.push(format!("workload/{name}={value}"));
        }
        for (name, r) in &p.volumes {
            let value = or_made(&r.database, gib(r.spec.size));
            out.push(format!("volume/{name}={value}"));
        }
        for (name, r) in &p.secrets {
            let value = or_made(&r.database, r.value.clone());
            out.push(format!("secret/{name}={value}"));
        }
        for (name, r) in &p.buckets {
            out.push(format!("bucket/{name}={}", gib(r.spec.quota.unwrap())));
        }
        for (name, r) in &p.databases {
            out.push(format!("database/{name}={}", gib(r.spec.storage)));
        }
        sorted(out)
    }

    fn sorted(mut l: Vec<String>) -> String {
        l.sort();
        if l.is_empty() {
            "none".into()
        } else {
            l.join(",")
        }
    }

    /// The model is `proofs/Ownlab/Apply.lean`.
    #[test]
    fn applies_as_the_model_says() {
        let project = n("p");
        let sort = |l: &str| sorted(l.split(',').map(str::to_owned).collect());
        let cases = include_str!("../testdata/apply.txt").split("case ");
        for case in cases.skip(1) {
            let l: Vec<&str> = case.lines().collect();
            let (manifest_before, secrets) = manifest(l[1]);
            let before = ApplyRequest {
                manifest: manifest_before,
                secrets,
                prune: true,
                dry_run: false,
            };
            let (old, _) = desired(&project, &Project::default(), &before).unwrap();
            assert_eq!(text(&old), sort(l[1]), "{case}");

            let (prune, wanted) = l[2].split_once(' ').unwrap();
            let (manifest, mut secrets) = manifest(wanted);
            for (name, value) in &mut secrets {
                // The value that a database's has already.
                if value == "100"
                    && let Some(r) = old.secrets.get(name).filter(|r| r.database.is_some())
                {
                    value.clone_from(&r.value);
                }
            }
            let req = ApplyRequest {
                manifest,
                secrets,
                prune: prune == "prune",
                dry_run: false,
            };
            let done = plan(&old, &req).and_then(|c| Ok((c, desired(&project, &old, &req)?.0)));
            let Ok((changes, new)) = done else {
                assert_eq!(l[3], "refused", "{case}");
                continue;
            };
            let action = |c: &PlannedChange| format!("{:?}", c.action).to_lowercase();
            let changes = changes.iter();
            let changes = changes.map(|c| format!("{}/{}={}", c.kind, c.name, action(c)));
            assert_eq!(sorted(changes.collect()), sort(l[3]), "{case}");
            let mut after = text(&new);
            let mut generated: Vec<&SecretRecord> = old.secrets.values().collect();
            generated.retain(|r| r.database.is_some());
            // A URL has the password in it.
            generated.sort_by_key(|r| std::cmp::Reverse(r.value.len()));
            for r in generated {
                after = after.replace(&r.value, "100");
            }
            assert_eq!(after, sort(l[4]), "{case}");

            let made = |name| old.volumes[name].database.is_some();
            let trash = new.trash.values().map(|r| match &r.resource {
                ownlab_api::api::TrashedResource::Volume(v) if made(&v.name) => {
                    format!("volume/{}=made", v.name)
                }
                ownlab_api::api::TrashedResource::Volume(v) => {
                    format!("volume/{}={}", v.name, v.size.as_u64() >> 30)
                }
                ownlab_api::api::TrashedResource::Bucket(b) => {
                    format!("bucket/{}={}", b.name, b.quota.unwrap().as_u64() >> 30)
                }
            });
            let disowned = crate::daemon::deleted_workloads(&old, &new);
            let disowned = disowned.iter().map(ToString::to_string).collect();
            let (trashed, gone) = l[5].split_once(' ').unwrap();
            assert_eq!(sorted(trash.collect()), sort(trashed), "{case}");
            assert_eq!(sorted(disowned), sort(gone), "{case}");
        }
    }

    #[tokio::test]
    async fn pruning_keeps_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let d = crate::inner::test_daemon(dir.path());
        let project: Name = "shop".parse().unwrap();
        let web = "project = \"shop\"\n[[workload]]\nname = \"web\"\nkind = \"container\"\nimage = \"alpine\"\n";
        apply(&d, request(web)).await.unwrap();
        let old = d.store.load_project(&project).unwrap();
        let mut new = Project::clone(&old);
        new.snapshots.insert(
            "before".parse().unwrap(),
            SnapshotRecord {
                spec: old.workloads.values().next().unwrap().spec.declared(),
                instance: "web-1".into(),
                created_at: OffsetDateTime::UNIX_EPOCH,
                volumes: Vec::new(),
                image_digest: None,
                host: String::new(),
                addresses: Vec::new(),
                bytes: 0,
                temporary: false,
            },
        );
        d.store.save_project(&project, &old, &new).unwrap();

        let done = apply(&d, request(&format!("{web}cpus = 2\n"))).await;
        assert_eq!(done.unwrap().changes.len(), 1);
        let p = d.store.load_project(&project).unwrap();
        assert_eq!(p.snapshots, new.snapshots);
    }

    /// Of the same name, but nothing else is the same.
    #[tokio::test]
    async fn a_database_does_not_take_over_what_it_replaces() {
        let by_hand = "project = \"shop\"\n[[volume]]\nname = \"db\"\nsize = \"20Gi\"\n\
                       [[workload]]\nname = \"db\"\nkind = \"container\"\nimage = \"postgres\"\n\
                       mounts = [{ volume = \"db\", path = \"/data\" }]\n";
        let database = "project = \"shop\"\n[[database]]\nname = \"db\"\nengine = \"postgres\"\n\
                        storage = \"1Gi\"\n";
        for (before, after) in [(by_hand, database), (database, by_hand)] {
            let dir = tempfile::tempdir().unwrap();
            let d = crate::inner::test_daemon(dir.path());
            let project: Name = "shop".parse().unwrap();
            apply(&d, request(before)).await.unwrap();
            let file = d.own_volumes.path("shop", "db");
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, "old").unwrap();
            let instance = crate::network::test_instance("db-1", "shop", "db", false);
            d.rt().instances.insert("db-1".into(), instance);

            apply(&d, request(after)).await.unwrap();
            let p = d.store.load_project(&project).unwrap();
            assert_eq!(p.trash.len(), 1);
            let (id, _) = p.trash.iter().next().unwrap();
            let kept = std::fs::read_to_string(d.own_volumes.trash_path("shop", id));
            assert_eq!(kept.unwrap(), "old");
            assert!(!file.exists());
            assert!(d.rt().instances["db-1"].orphaned);
        }
    }
}
