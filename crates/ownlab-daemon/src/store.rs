//! Persistent desired state (redb).
//!
//! One table maps `"<kind>/<project>/<name>"` to JSON records. Job runs live
//! under `"run/<project>/<workload>/<run id>"`, deleted volumes and buckets
//! under `"trash/<project>/<id>"`, registry tokens under
//! `"registry-token/<name>"`, the web console's passkeys under
//! `"passkey/<credential id>"` (their user handle is `"web-user"`), and
//! database backups under `"backup/<project>/<id>"`. A project's policy is
//! `"policy/<project>/policy"`.
//!
//! A managed database (`"database/<project>/<name>"`) runs as a workload,
//! keeps its data on a volume, and has secrets; those records carry
//! `database` naming it, and are made and removed with it
//! ([`crate::databases::materialize`]).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use ownlab_api::Manifest;
use ownlab_api::api::{BackupView, JobRun, Origin, TrashedResource};
use ownlab_api::name::Name;
use ownlab_api::resource::{BucketSpec, DatabaseSpec, NetworkSpec, VolumeSpec, WorkloadSpec};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

const TABLE: TableDefinition<&str, &str> = TableDefinition::new("state");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NetworkRecord {
    pub spec: NetworkSpec,
    /// The IPv4 subnet, for reaching the internet.
    pub subnet: Ipv4Net,
    /// The IPv6 /64, out of the host's prefix: for everything else.
    #[serde(default)]
    pub subnet6: Option<Ipv6Net>,
    pub origin: Origin,
}

/// A project's policy, as written ([`ownlab_api::policy`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyRecord {
    pub source: String,
    pub origin: Origin,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VolumeRecord {
    pub spec: VolumeSpec,
    pub origin: Origin,
    /// The database whose data it holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Name>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BucketRecord {
    pub spec: BucketSpec,
    pub origin: Origin,
}

/// A deleted volume or bucket whose data is kept until it is purged.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrashRecord {
    pub resource: TrashedResource,
    #[serde(with = "time::serde::rfc3339")]
    pub deleted_at: OffsetDateTime,
    pub deleted_by: Origin,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecretRecord {
    pub value: String,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    pub origin: Origin,
    /// The database that owns it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Name>,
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
    /// The database whose server this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Name>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DatabaseRecord {
    pub spec: DatabaseSpec,
    pub origin: Origin,
}

/// A registry token. Only a hash of its secret is kept.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegistryTokenRecord {
    pub name: Name,
    pub hash: String,
    pub push: bool,
    #[serde(default)]
    pub repositories: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
}

/// A passkey that signs in to the web console. The `WebAuthn` states are
/// `webauthn_rp`'s binary encodings, in hex.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PasskeyRecord {
    /// The credential ID, hex.
    pub id: String,
    /// Who registered it (their tailnet login, when known).
    pub label: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_used: Option<OffsetDateTime>,
    pub static_state: String,
    pub dynamic_state: String,
}

/// Every resource of one project.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Project {
    /// Who may talk to whom. Workloads' derived networking fields follow it
    /// ([`crate::policy::derive`]).
    pub policy: PolicyRecord,
    /// The project's network (one, made by the daemon; see
    /// [`ownlab_api::resource::NetworkSpec`]).
    pub networks: BTreeMap<Name, NetworkRecord>,
    pub volumes: BTreeMap<Name, VolumeRecord>,
    pub buckets: BTreeMap<Name, BucketRecord>,
    pub secrets: BTreeMap<Name, SecretRecord>,
    pub workloads: BTreeMap<Name, WorkloadRecord>,
    pub databases: BTreeMap<Name, DatabaseRecord>,
    /// Deleted volumes and buckets by trash id.
    pub trash: BTreeMap<String, TrashRecord>,
}

impl Project {
    /// The project as a manifest (secrets without sources).
    pub fn to_manifest(&self, project: &Name) -> Manifest {
        let mut m = Manifest::empty(project.clone());
        m.policy.clone_from(&self.policy.source);
        // What a database made is part of the database.
        m.volumes = self
            .volumes
            .values()
            .filter(|r| r.database.is_none())
            .map(|r| r.spec.clone())
            .collect();
        m.buckets = self.buckets.values().map(|r| r.spec.clone()).collect();
        m.secrets = self
            .secrets
            .iter()
            .filter(|(_, r)| r.database.is_none())
            .map(|(n, _)| ownlab_api::resource::SecretSpec {
                name: n.clone(),
                from_env: None,
                from_file: None,
            })
            .collect();
        m.workloads = self
            .workloads
            .values()
            .filter(|r| r.database.is_none())
            .map(|r| r.spec.declared())
            .collect();
        m.databases = self.databases.values().map(|r| r.spec.clone()).collect();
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
        let store = Self { db: Arc::new(db) };
        crate::policy::migrate(&store.db, TABLE).context("moving networking rules to policies")?;
        crate::policy::migrate_host_ports(&store.db, TABLE)
            .context("moving databases' host ports to policies")?;
        Ok(store)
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
        for kind in [
            "network", "volume", "bucket", "secret", "workload", "database", "trash", "backup",
            "policy",
        ] {
            for (k, _) in self.scan(&format!("{kind}/"))? {
                if let Some(p) = k.split('/').nth(1).and_then(|p| p.parse().ok()) {
                    out.insert(p);
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    pub fn load_project(&self, project: &Name) -> Result<Project> {
        fn load<K: std::str::FromStr + Ord, T: DeserializeOwned>(
            s: &Store,
            kind: &str,
            project: &Name,
        ) -> Result<BTreeMap<K, T>> {
            s.scan_typed::<T>(&format!("{kind}/{project}/"))?
                .into_iter()
                .map(|(k, v)| {
                    let name = k
                        .rsplit('/')
                        .next()
                        .unwrap_or_default()
                        .parse()
                        .map_err(|_| anyhow::anyhow!("bad name in store: {k}"))?;
                    Ok((name, v))
                })
                .collect()
        }
        let policy = self
            .get(&key("policy", project.as_str(), "policy"))?
            .map(|v| serde_json::from_str(&v).context("decoding the policy"))
            .transpose()?
            .unwrap_or_default();
        let mut p = Project {
            policy,
            networks: load(self, "network", project)?,
            volumes: load(self, "volume", project)?,
            buckets: load(self, "bucket", project)?,
            secrets: load(self, "secret", project)?,
            workloads: load(self, "workload", project)?,
            databases: load(self, "database", project)?,
            trash: load(self, "trash", project)?,
        };
        crate::policy::derive(&mut p);
        Ok(p)
    }

    fn get(&self, key: &str) -> Result<Option<String>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TABLE)?;
        Ok(table.get(key)?.map(|v| v.value().to_owned()))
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
            sync!(databases, "database");
            sync!(trash, "trash");
            let k = key("policy", project.as_str(), "policy");
            if new.policy == PolicyRecord::default() {
                table.remove(k.as_str())?;
            } else if old.policy != new.policy {
                table.insert(k.as_str(), serde_json::to_string(&new.policy)?.as_str())?;
            }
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

    // ----- registry tokens -----

    pub fn registry_tokens(&self) -> Result<Vec<RegistryTokenRecord>> {
        Ok(self
            .scan_typed::<RegistryTokenRecord>("registry-token/")?
            .into_iter()
            .map(|(_, v)| v)
            .collect())
    }

    /// Add a token; false if one of that name exists.
    pub fn add_registry_token(&self, t: &RegistryTokenRecord) -> Result<bool> {
        let k = format!("registry-token/{}", t.name);
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(TABLE)?;
            if table.get(k.as_str())?.is_some() {
                return Ok(false);
            }
            table.insert(k.as_str(), serde_json::to_string(t)?.as_str())?;
        }
        txn.commit()?;
        Ok(true)
    }

    /// Remove a token; false if there was none.
    pub fn remove_registry_token(&self, name: &Name) -> Result<bool> {
        let k = format!("registry-token/{name}");
        let txn = self.db.begin_write()?;
        let removed = txn.open_table(TABLE)?.remove(k.as_str())?.is_some();
        txn.commit()?;
        Ok(removed)
    }

    // ----- web console -----

    pub fn passkeys(&self) -> Result<Vec<PasskeyRecord>> {
        Ok(self
            .scan_typed::<PasskeyRecord>("passkey/")?
            .into_iter()
            .map(|(_, v)| v)
            .collect())
    }

    /// Add or update a passkey.
    pub fn put_passkey(&self, p: &PasskeyRecord) -> Result<()> {
        self.put(&format!("passkey/{}", p.id), &serde_json::to_string(p)?)
    }

    /// Add a passkey only if there are none yet (the first one is
    /// registered without signing in); false if there are.
    pub fn add_first_passkey(&self, p: &PasskeyRecord) -> Result<bool> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(TABLE)?;
            if table
                .range("passkey/".."passkey0")?
                .next()
                .transpose()?
                .is_some()
            {
                return Ok(false);
            }
            let k = format!("passkey/{}", p.id);
            table.insert(k.as_str(), serde_json::to_string(p)?.as_str())?;
        }
        txn.commit()?;
        Ok(true)
    }

    /// Remove passkeys: one, or every one with `None`. Returns how many.
    pub fn remove_passkeys(&self, id: Option<&str>) -> Result<usize> {
        let keys: Vec<String> = match id {
            Some(id) => vec![format!("passkey/{id}")],
            None => self.scan("passkey/")?.into_iter().map(|(k, _)| k).collect(),
        };
        let txn = self.db.begin_write()?;
        let mut n = 0;
        {
            let mut table = txn.open_table(TABLE)?;
            for k in keys {
                n += usize::from(table.remove(k.as_str())?.is_some());
            }
        }
        txn.commit()?;
        Ok(n)
    }

    /// The web console's user handle (hex), created on first use.
    pub fn web_user(&self, new: impl FnOnce() -> String) -> Result<String> {
        let txn = self.db.begin_write()?;
        let user = {
            let mut table = txn.open_table(TABLE)?;
            let existing = table.get("web-user")?.map(|v| v.value().to_owned());
            if let Some(u) = existing {
                u
            } else {
                let u = new();
                table.insert("web-user", u.as_str())?;
                u
            }
        };
        txn.commit()?;
        Ok(user)
    }

    fn put(&self, key: &str, value: &str) -> Result<()> {
        let txn = self.db.begin_write()?;
        txn.open_table(TABLE)?.insert(key, value)?;
        txn.commit()?;
        Ok(())
    }

    // ----- database backups -----

    pub fn put_backup(&self, b: &BackupView) -> Result<()> {
        self.put(
            &format!("backup/{}/{}", b.project, b.id),
            &serde_json::to_string(b)?,
        )
    }

    /// Backups of a project, oldest first (ids sort by time).
    pub fn backups(&self, project: &Name) -> Result<Vec<BackupView>> {
        Ok(self
            .scan_typed::<BackupView>(&format!("backup/{project}/"))?
            .into_iter()
            .map(|(_, v)| v)
            .collect())
    }

    /// Every backup of every project.
    pub fn all_backups(&self) -> Result<Vec<BackupView>> {
        Ok(self
            .scan_typed::<BackupView>("backup/")?
            .into_iter()
            .map(|(_, v)| v)
            .collect())
    }

    pub fn delete_backup(&self, project: &Name, id: &str) -> Result<bool> {
        let k = format!("backup/{project}/{id}");
        let txn = self.db.begin_write()?;
        let removed = txn.open_table(TABLE)?.remove(k.as_str())?.is_some();
        txn.commit()?;
        Ok(removed)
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

    /// Forget what a deleted project leaves in the store besides its
    /// resources: job runs.
    pub fn delete_project_rest(&self, project: &Name) -> Result<()> {
        let keys: Vec<String> = self
            .scan(&format!("run/{project}/"))?
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(TABLE)?;
            for k in &keys {
                table.remove(k.as_str())?;
            }
        }
        txn.commit()?;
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

#[cfg(test)]
mod tests {
    use ownlab_api::resource::VolumeSpec;

    use super::*;

    fn volume(name: &str) -> VolumeSpec {
        VolumeSpec {
            name: name.parse().unwrap(),
            size: bytesize::ByteSize::gib(1),
        }
    }

    #[test]
    fn trash_is_saved_and_keeps_the_project_listed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db.redb")).unwrap();
        let project: Name = "p".parse().unwrap();

        let mut with_volume = Project::default();
        with_volume.volumes.insert(
            "data".parse().unwrap(),
            VolumeRecord {
                spec: volume("data"),
                origin: Origin::Cli,
                database: None,
            },
        );
        store
            .save_project(&project, &Project::default(), &with_volume)
            .unwrap();

        // Deleting moves the record to the trash in the same transaction.
        let mut trashed = with_volume.clone();
        let id = crate::trash::take(
            &mut trashed,
            crate::trash::Kind::Volume,
            &"data".parse().unwrap(),
            Origin::Apply,
        )
        .unwrap();
        store
            .save_project(&project, &with_volume, &trashed)
            .unwrap();

        let loaded = store.load_project(&project).unwrap();
        assert!(loaded.volumes.is_empty());
        assert_eq!(
            loaded.trash[&id].resource,
            TrashedResource::Volume(volume("data"))
        );
        assert_eq!(loaded.trash[&id].deleted_by, Origin::Apply);
        // A project with only trash is still a project (its data is kept).
        assert_eq!(store.projects().unwrap(), vec![project.clone()]);
        // Exports never mention the trash.
        assert_eq!(loaded.to_manifest(&project).volumes, Vec::new());
    }
}
