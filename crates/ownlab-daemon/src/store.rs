//! Persistent desired state (redb).
//!
//! One table maps `"<kind>/<project>/<name>"` to JSON records. Job runs live
//! under `"run/<project>/<workload>/<run id>"`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use ipnet::Ipv4Net;
use ownlab_api::Manifest;
use ownlab_api::api::{JobRun, Origin};
use ownlab_api::name::Name;
use ownlab_api::resource::{BucketSpec, NetworkSpec, VolumeSpec, WorkloadSpec};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

const TABLE: TableDefinition<&str, &str> = TableDefinition::new("state");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NetworkRecord {
    pub spec: NetworkSpec,
    pub subnet: Ipv4Net,
    pub origin: Origin,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VolumeRecord {
    pub spec: VolumeSpec,
    pub origin: Origin,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BucketRecord {
    pub spec: BucketSpec,
    pub origin: Origin,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecretRecord {
    pub value: String,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    pub origin: Origin,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkloadRecord {
    pub spec: WorkloadSpec,
    pub stopped: bool,
    pub origin: Origin,
    /// Bumped whenever the spec changes; instances of older generations are
    /// replaced.
    pub generation: u64,
    /// The generation whose instances ran to completion and are not to be
    /// restarted (so a one-off doesn't run again after a daemon restart).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed: Option<u64>,
}

/// Every resource of one project.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Project {
    pub networks: BTreeMap<Name, NetworkRecord>,
    pub volumes: BTreeMap<Name, VolumeRecord>,
    pub buckets: BTreeMap<Name, BucketRecord>,
    pub secrets: BTreeMap<Name, SecretRecord>,
    pub workloads: BTreeMap<Name, WorkloadRecord>,
}

impl Project {
    /// The project as a manifest (secrets without sources).
    pub fn to_manifest(&self, project: &Name) -> Manifest {
        let mut m = Manifest::empty(project.clone());
        m.networks = self.networks.values().map(|r| r.spec.clone()).collect();
        m.volumes = self.volumes.values().map(|r| r.spec.clone()).collect();
        m.buckets = self.buckets.values().map(|r| r.spec.clone()).collect();
        m.secrets = self
            .secrets
            .keys()
            .map(|n| ownlab_api::resource::SecretSpec {
                name: n.clone(),
                from_env: None,
                from_file: None,
            })
            .collect();
        m.workloads = self.workloads.values().map(|r| r.spec.clone()).collect();
        m
    }
}

#[derive(Debug, Clone)]
pub struct Store {
    db: Arc<Database>,
}

fn key(kind: &str, project: &str, name: &str) -> String {
    format!("{kind}/{project}/{name}")
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let db = Database::create(path).with_context(|| format!("opening {}", path.display()))?;
        let txn = db.begin_write()?;
        txn.open_table(TABLE)?;
        txn.commit()?;
        Ok(Self { db: Arc::new(db) })
    }

    /// All (key, value) pairs whose key starts with `prefix`.
    fn scan(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TABLE)?;
        let mut out = Vec::new();
        for item in table.range(prefix..)? {
            let (k, v) = item?;
            let k = k.value();
            if !k.starts_with(prefix) {
                break;
            }
            out.push((k.to_owned(), v.value().to_owned()));
        }
        Ok(out)
    }

    fn scan_typed<T: DeserializeOwned>(&self, prefix: &str) -> Result<Vec<(String, T)>> {
        self.scan(prefix)?
            .into_iter()
            .map(|(k, v)| {
                let value = serde_json::from_str(&v).with_context(|| format!("decoding {k}"))?;
                Ok((k, value))
            })
            .collect()
    }

    /// Every project that has at least one resource.
    pub fn projects(&self) -> Result<Vec<Name>> {
        let mut out = std::collections::BTreeSet::new();
        for kind in ["network", "volume", "bucket", "secret", "workload"] {
            for (k, _) in self.scan(&format!("{kind}/"))? {
                if let Some(p) = k.split('/').nth(1).and_then(|p| p.parse().ok()) {
                    out.insert(p);
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    pub fn load_project(&self, project: &Name) -> Result<Project> {
        fn load<T: DeserializeOwned>(
            s: &Store,
            kind: &str,
            project: &Name,
        ) -> Result<BTreeMap<Name, T>> {
            s.scan_typed::<T>(&format!("{kind}/{project}/"))?
                .into_iter()
                .map(|(k, v)| {
                    let name = k
                        .rsplit('/')
                        .next()
                        .unwrap_or_default()
                        .parse()
                        .context("bad name in store")?;
                    Ok((name, v))
                })
                .collect()
        }
        Ok(Project {
            networks: load(self, "network", project)?,
            volumes: load(self, "volume", project)?,
            buckets: load(self, "bucket", project)?,
            secrets: load(self, "secret", project)?,
            workloads: load(self, "workload", project)?,
        })
    }

    /// Replace a project's resources with `new` in one transaction.
    pub fn save_project(&self, project: &Name, old: &Project, new: &Project) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(TABLE)?;
            macro_rules! sync {
                ($field:ident, $kind:literal) => {
                    for name in old.$field.keys() {
                        if !new.$field.contains_key(name) {
                            table.remove(key($kind, project.as_str(), name.as_str()).as_str())?;
                        }
                    }
                    for (name, rec) in &new.$field {
                        if old.$field.get(name) != Some(rec) {
                            let v = serde_json::to_string(rec)?;
                            table.insert(
                                key($kind, project.as_str(), name.as_str()).as_str(),
                                v.as_str(),
                            )?;
                        }
                    }
                };
            }
            sync!(networks, "network");
            sync!(volumes, "volume");
            sync!(buckets, "bucket");
            sync!(secrets, "secret");
            sync!(workloads, "workload");
        }
        txn.commit()?;
        Ok(())
    }

    /// Every network in every project (for subnet allocation).
    pub fn all_networks(&self) -> Result<Vec<(Name, Name, NetworkRecord)>> {
        Ok(self
            .scan_typed::<NetworkRecord>("network/")?
            .into_iter()
            .filter_map(|(k, v)| {
                let mut parts = k.split('/').skip(1);
                Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?, v))
            })
            .collect())
    }

    /// Every workload in every project.
    pub fn all_workloads(&self) -> Result<Vec<(Name, WorkloadRecord)>> {
        Ok(self
            .scan_typed::<WorkloadRecord>("workload/")?
            .into_iter()
            .filter_map(|(k, v)| Some((k.split('/').nth(1)?.parse().ok()?, v)))
            .collect())
    }

    /// Every bucket in every project.
    pub fn all_buckets(&self) -> Result<Vec<(Name, Name)>> {
        Ok(self
            .scan("bucket/")?
            .into_iter()
            .filter_map(|(k, _)| {
                let mut parts = k.split('/').skip(1);
                Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
            })
            .collect())
    }

    /// Record that a workload generation ran to completion.
    pub fn mark_completed(&self, project: &Name, workload: &Name, generation: u64) -> Result<()> {
        let k = key("workload", project.as_str(), workload.as_str());
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(TABLE)?;
            let current = table.get(k.as_str())?.map(|v| v.value().to_owned());
            if let Some(v) = current {
                let mut rec: WorkloadRecord = serde_json::from_str(&v)?;
                if rec.generation == generation {
                    rec.completed = Some(generation);
                    let v = serde_json::to_string(&rec)?;
                    table.insert(k.as_str(), v.as_str())?;
                }
            }
        }
        txn.commit()?;
        Ok(())
    }

    // ----- job runs -----

    pub fn put_run(&self, run: &JobRun) -> Result<()> {
        let k = format!("run/{}/{}/{}", run.project, run.workload, run.id);
        let v = serde_json::to_string(run)?;
        let txn = self.db.begin_write()?;
        txn.open_table(TABLE)?.insert(k.as_str(), v.as_str())?;
        txn.commit()?;
        Ok(())
    }

    /// Runs of a workload, oldest first (run ids sort by time).
    pub fn runs(&self, project: &Name, workload: &Name) -> Result<Vec<JobRun>> {
        Ok(self
            .scan_typed::<JobRun>(&format!("run/{project}/{workload}/"))?
            .into_iter()
            .map(|(_, v)| v)
            .collect())
    }

    /// Forget the run history of a deleted workload.
    pub fn delete_runs(&self, project: &Name, workload: &Name) -> Result<()> {
        for run in self.runs(project, workload)? {
            self.delete_run(&run)?;
        }
        Ok(())
    }

    pub fn delete_run(&self, run: &JobRun) -> Result<()> {
        let k = format!("run/{}/{}/{}", run.project, run.workload, run.id);
        let txn = self.db.begin_write()?;
        txn.open_table(TABLE)?.remove(k.as_str())?;
        txn.commit()?;
        Ok(())
    }
}
