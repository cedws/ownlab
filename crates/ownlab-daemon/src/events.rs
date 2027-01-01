//! The event stream behind `ownlab events`: instance lifecycle and changes to
//! desired state. Recent events are kept in memory (not persisted).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use ownlab_api::name::Name;
use ownlab_api::status::{Event, InstanceState};
use time::OffsetDateTime;
use tokio::sync::broadcast;

use crate::store::{DatabaseRecord, Project};

const KEEP: usize = 1000;

#[derive(Debug)]
pub struct Events {
    tx: broadcast::Sender<Event>,
    recent: Mutex<VecDeque<Event>>,
}

impl Default for Events {
    fn default() -> Self {
        Self {
            tx: broadcast::channel(256).0,
            recent: Mutex::new(VecDeque::with_capacity(KEEP)),
        }
    }
}

impl Events {
    pub fn emit(&self, event: Event) {
        let mut recent = self
            .recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if recent.len() == KEEP {
            recent.pop_front();
        }
        recent.push_back(event.clone());
        // Sent under the lock so `subscribe` never misses or repeats one.
        let _ = self.tx.send(event);
    }

    /// Recent events plus a receiver for everything after them.
    pub fn subscribe(&self) -> (Vec<Event>, broadcast::Receiver<Event>) {
        let recent = self
            .recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (recent.iter().cloned().collect(), self.tx.subscribe())
    }
}

pub fn event(
    project: &Name,
    kind: &str,
    name: impl Into<String>,
    workload: Option<&Name>,
    action: impl Into<String>,
    detail: Option<String>,
) -> Event {
    Event {
        time: OffsetDateTime::now_utc(),
        project: project.clone(),
        kind: kind.into(),
        name: name.into(),
        workload: workload.cloned(),
        action: action.into(),
        detail,
    }
}

pub fn state_name(state: InstanceState) -> String {
    serde_json::to_value(state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Events for the differences between two versions of a project.
pub fn changes(project: &Name, old: &Project, new: &Project) -> Vec<Event> {
    fn diff<T: PartialEq>(
        out: &mut Vec<Event>,
        project: &Name,
        kind: &str,
        old: &BTreeMap<Name, T>,
        new: &BTreeMap<Name, T>,
    ) {
        for (name, v) in new {
            match old.get(name) {
                None => out.push(event(project, kind, name.as_str(), None, "created", None)),
                Some(o) if o != v => {
                    out.push(event(project, kind, name.as_str(), None, "updated", None));
                }
                Some(_) => {}
            }
        }
        for name in old.keys().filter(|n| !new.contains_key(*n)) {
            out.push(event(project, kind, name.as_str(), None, "deleted", None));
        }
    }
    let mut out = Vec::new();
    if old.policy.source != new.policy.source {
        out.push(event(
            project,
            "policy",
            project.as_str(),
            None,
            "updated",
            None,
        ));
    }
    diff(&mut out, project, "network", &old.networks, &new.networks);
    diff(&mut out, project, "secret", &old.secrets, &new.secrets);
    diff(
        &mut out,
        project,
        "database",
        &old.databases,
        &new.databases,
    );
    let kept = |p: &Project| -> BTreeMap<Name, _> {
        let kept = p.snapshots.iter().filter(|(_, s)| !s.temporary);
        kept.map(|(n, s)| (n.clone(), s.clone())).collect()
    };
    diff(&mut out, project, "snapshot", &kept(old), &kept(new));
    // A deleted volume or bucket goes to the trash: say so rather than
    // "deleted", and say when it is restored or purged.
    let trashed: Vec<_> = new
        .trash
        .iter()
        .filter(|(id, _)| !old.trash.contains_key(*id))
        .collect();
    let mut storage = Vec::new();
    diff(&mut storage, project, "volume", &old.volumes, &new.volumes);
    diff(&mut storage, project, "bucket", &old.buckets, &new.buckets);
    storage.retain(|e| {
        e.action != "deleted"
            || !trashed
                .iter()
                .any(|(_, t)| t.resource.kind() == e.kind && t.resource.name().as_str() == e.name)
    });
    for (id, t) in &trashed {
        storage.push(event(
            project,
            t.resource.kind(),
            t.resource.name().as_str(),
            None,
            "trashed",
            Some(format!("kept in the trash as {id}")),
        ));
    }
    // An entry leaves the trash by being restored (which creates the
    // resource again, possibly under another name) or purged, or as what a
    // database had before a restore that is undone.
    for (id, t) in old
        .trash
        .iter()
        .filter(|(id, _)| !new.trash.contains_key(*id))
    {
        let detail = Some(format!("from trash entry {id}"));
        let undone = |(_, r): &(&Name, &DatabaseRecord)| r.restoring.as_ref() == Some(id);
        if let Some((db, _)) = old.databases.iter().find(undone) {
            storage.push(event(
                project,
                t.resource.kind(),
                db.as_str(),
                None,
                "restored",
                detail,
            ));
        } else if let Some(e) = storage
            .iter_mut()
            .find(|e| e.kind == t.resource.kind() && e.action == "created")
        {
            e.action = "restored".into();
            e.detail = detail;
        } else {
            storage.push(event(
                project,
                t.resource.kind(),
                t.resource.name().as_str(),
                None,
                "purged",
                Some(format!("trash entry {id}; its data is deleted")),
            ));
        }
    }
    out.extend(storage);

    for (name, w) in &new.workloads {
        let action = match old.workloads.get(name) {
            None => "created",
            Some(o) if o.stopped != w.stopped => {
                if w.stopped {
                    "stopped"
                } else {
                    "started"
                }
            }
            Some(o) if o.generation != w.generation => "updated",
            Some(o) if o.spec != w.spec => "policy-updated",
            Some(_) => continue,
        };
        out.push(event(
            project,
            "workload",
            name.as_str(),
            None,
            action,
            None,
        ));
    }
    for name in old
        .workloads
        .keys()
        .filter(|n| !new.workloads.contains_key(*n))
    {
        out.push(event(
            project,
            "workload",
            name.as_str(),
            None,
            "deleted",
            None,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use ownlab_api::api::Origin;
    use ownlab_api::resource::VolumeSpec;

    use super::*;
    use crate::store::VolumeRecord;
    use crate::trash::{Kind, take};

    fn actions(old: &Project, new: &Project) -> Vec<(String, String, String)> {
        changes(&"p".parse().unwrap(), old, new)
            .into_iter()
            .map(|e| (e.kind, e.name, e.action))
            .collect()
    }

    fn triple(kind: &str, name: &str, action: &str) -> (String, String, String) {
        (kind.into(), name.into(), action.into())
    }

    #[test]
    fn trash_events() {
        let mut live = Project::default();
        live.volumes.insert(
            "data".parse().unwrap(),
            VolumeRecord {
                spec: VolumeSpec {
                    name: "data".parse().unwrap(),
                    size: bytesize::ByteSize::gib(1),
                    drive: None,
                },
                origin: Origin::Cli,
                database: None,
                from: None,
            },
        );
        let mut trashed = live.clone();
        let id = take(
            &mut trashed,
            Kind::Volume,
            &"data".parse().unwrap(),
            Origin::Cli,
        )
        .unwrap();
        assert_eq!(
            actions(&live, &trashed),
            vec![triple("volume", "data", "trashed")]
        );

        // Restored under another name.
        let mut restored = trashed.clone();
        let mut rec = restored.trash.remove(&id).unwrap();
        let ownlab_api::api::TrashedResource::Volume(spec) = &mut rec.resource else {
            unreachable!()
        };
        spec.name = "data2".parse().unwrap();
        restored.volumes.insert(
            "data2".parse().unwrap(),
            VolumeRecord {
                spec: spec.clone(),
                origin: Origin::Cli,
                database: None,
                from: None,
            },
        );
        assert_eq!(
            actions(&trashed, &restored),
            vec![triple("volume", "data2", "restored")]
        );

        // A restore of a database that is undone: its data is back, and the
        // volume was there all along.
        let mut undone = trashed.clone();
        undone.volumes = live.volumes.clone();
        let mut restoring = undone.clone();
        undone.trash.clear();
        let db = |restoring: Option<&String>| -> crate::store::DatabaseRecord {
            serde_json::from_value(serde_json::json!({
                "spec": { "name": "data", "engine": "postgres" }, "origin": Origin::Cli,
                "restoring": restoring,
            }))
            .unwrap()
        };
        let name: Name = "data".parse().unwrap();
        restoring.databases.insert(name.clone(), db(Some(&id)));
        undone.databases.insert(name, db(None));
        assert_eq!(
            actions(&restoring, &undone),
            vec![
                triple("database", "data", "updated"),
                triple("volume", "data", "restored")
            ]
        );

        let mut purged = trashed.clone();
        purged.trash.clear();
        assert_eq!(
            actions(&trashed, &purged),
            vec![triple("volume", "data", "purged")]
        );
    }

    /// The model is `proofs/Ownlab/Edges.lean`.
    #[test]
    fn changes_are_reported_as_the_model_says() {
        for line in include_str!("../testdata/reports.txt").lines().skip(2) {
            let (mut old, mut new) = (Project::default(), Project::default());
            let mut want = Vec::new();
            for item in line.split(' ') {
                let w: Vec<&str> = item.split(':').collect();
                let name: Name = w[1].parse().unwrap();
                for (p, value) in [(&mut old, w[2]), (&mut new, w[3])] {
                    if value == "-" {
                        continue;
                    }
                    if w[0] == "secret" {
                        let rec = serde_json::json!({
                            "value": value, "updated_at": "2026-01-01T00:00:00Z", "origin": Origin::Cli,
                        });
                        p.secrets
                            .insert(name.clone(), serde_json::from_value(rec).unwrap());
                    } else {
                        let image = &value[2..];
                        let spec = serde_json::json!({ "name": name, "kind": "container", "image": image });
                        let spec = serde_json::from_value(spec).unwrap();
                        let mut rec = crate::store::WorkloadRecord::new(spec, Origin::Cli);
                        rec.stopped = value.starts_with('1');
                        rec.generation = value[1..2].parse().unwrap();
                        p.workloads.insert(name.clone(), rec);
                    }
                }
                if w[4] != "-" {
                    want.push(triple(w[0], w[1], w[4]));
                }
            }
            let mut got = actions(&old, &new);
            got.sort();
            want.sort();
            assert_eq!(got, want, "{line}");
        }
    }
}
