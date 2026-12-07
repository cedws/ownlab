//! The event stream behind `ownlab events`: instance lifecycle and changes to
//! desired state. Recent events are kept in memory (not persisted).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use ownlab_api::name::Name;
use ownlab_api::status::{Event, InstanceState};
use time::OffsetDateTime;
use tokio::sync::broadcast;

use crate::store::Project;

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
    diff(&mut out, project, "network", &old.networks, &new.networks);
    diff(&mut out, project, "volume", &old.volumes, &new.volumes);
    diff(&mut out, project, "bucket", &old.buckets, &new.buckets);
    diff(&mut out, project, "secret", &old.secrets, &new.secrets);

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
