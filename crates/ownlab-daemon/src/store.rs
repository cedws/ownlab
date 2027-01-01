//! Persistent desired state (redb).
//!
//! One table maps `"<kind>/<project>/<name>"` to JSON records. Job runs live
//! under `"run/<project>/<workload>/<run id>"`, deleted volumes and buckets
//! under `"trash/<project>/<id>"`, snapshots under
//! `"snapshot/<project>/<name>"`, registry tokens under
//! `"registry-token/<name>"`, the web console's passkeys under
//! `"passkey/<credential id>"` (their user handle is `"web-user"`), clients
//! with access under `"grant/<id>"`, and
//! database backups under `"backup/<project>/<id>"`. A project's policy is
//! `"policy/<project>/policy"`.
//!
//! A managed database (`"database/<project>/<name>"`) runs as a workload,
//! keeps its data on a volume, and has secrets; those records carry
//! `database` naming it, and are made and removed with it
//! ([`crate::databases::materialize`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::{Context, Result, bail};
use ipnet::{Ipv4Net, Ipv6Net};
use ownlab_api::Manifest;
use ownlab_api::api::{BackupView, JobRun, Origin, TrashedResource};
use ownlab_api::name::Name;
use ownlab_api::resource::{
    BucketSpec, DatabaseSpec, NetworkSpec, VolumeSpec, WorkloadKind, WorkloadSpec,
};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

const TABLE: TableDefinition<&str, &str> = TableDefinition::new("state");
type Table<'t> = redb::Table<'t, &'static str, &'static str>;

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
    /// Where its data is still to be copied from. The first instance to
    /// attach it does that, of whatever workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<SavedVolume>,
}

/// A volume in a snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedVolume {
    pub snapshot: Name,
    /// What it is called there.
    pub volume: Name,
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
    /// The name of the live resource in whose place its data still is, or is
    /// about to be again. Until this is cleared nothing else may use that
    /// place (see [`crate::trash`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<Name>,
    /// [`VolumeRecord::from`], for when it is brought back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<SavedVolume>,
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
    /// The replicas that ran to completion and are not to be restarted (so a
    /// one-off doesn't run again after a daemon restart).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed: Option<Completed>,
    /// The database whose server this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Name>,
    /// The snapshot its next instances start from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<Resume>,
}

/// Which replica slots of a generation have run to completion.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(from = "SavedCompleted")]
pub struct Completed {
    pub generation: u64,
    /// All of them, if it isn't known which.
    pub slots: Option<BTreeSet<u32>>,
}

/// It used to be only the generation.
#[derive(Deserialize)]
#[serde(untagged)]
enum SavedCompleted {
    All(u64),
    Slots {
        generation: u64,
        slots: Option<BTreeSet<u32>>,
    },
}

impl From<SavedCompleted> for Completed {
    fn from(saved: SavedCompleted) -> Self {
        let (generation, slots) = match saved {
            SavedCompleted::All(generation) => (generation, None),
            SavedCompleted::Slots { generation, slots } => (generation, slots),
        };
        Self { generation, slots }
    }
}

impl Completed {
    pub fn is(&self, generation: u64, slot: u32) -> bool {
        self.generation == generation && self.slots.as_ref().is_none_or(|s| s.contains(&slot))
    }
}

/// Which replica slots are still to start from a snapshot. A slot leaves
/// before its guest runs: what the guest then does to its volumes no longer
/// fits the snapshot's memory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Resume {
    pub snapshot: Name,
    pub slots: BTreeSet<u32>,
    /// The workload was changed since: they boot from the snapshot's disk
    /// rather than go on from its memory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub afresh: bool,
}

/// A saved instance ([`crate::snapshots`]).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotRecord {
    /// The workload, as it was.
    pub spec: WorkloadSpec,
    pub instance: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// The volumes it had mounted.
    pub volumes: Vec<VolumeSpec>,
    /// The image a container runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    /// Its memory only fits this: the host ([`crate::snapshots::host`]),
    pub host: String,
    /// and, for a VM, these MAC and IP addresses.
    pub addresses: Vec<String>,
    pub bytes: u64,
    /// Made to fork a running instance; it goes once the fork runs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub temporary: bool,
}

impl WorkloadRecord {
    pub fn new(spec: WorkloadSpec, origin: Origin) -> Self {
        Self {
            spec,
            stopped: false,
            origin,
            generation: 1,
            completed: None,
            database: None,
            resume: None,
        }
    }

    /// Have only some replicas start from a snapshot, of those that still
    /// are to.
    fn retain_resume(&mut self, keep: impl Fn(u32) -> bool) {
        if let Some(resume) = &mut self.resume {
            resume.slots.retain(|slot| keep(*slot));
            if resume.slots.is_empty() {
                self.resume = None;
            }
        }
    }

    /// Have those that are to start from a snapshot do so without its memory,
    /// which is of the workload as it was. A VM still gets its disk. Volumes
    /// know themselves what they are to hold ([`VolumeRecord::from`]).
    pub fn boot_afresh(&mut self) {
        match &mut self.resume {
            Some(resume) if self.spec.kind == WorkloadKind::Vm => resume.afresh = true,
            resume => *resume = None,
        }
    }

    /// Whether no replica is to run (again).
    pub fn is_completed(&self) -> bool {
        let completed = self.completed.as_ref();
        completed.is_some_and(|c| (0..self.spec.replicas).all(|s| c.is(self.generation, s)))
    }

    /// Give the workload a new spec. Its instances are replaced (a new
    /// generation) only if they have to be. Returns whether the running ones
    /// are to be resized instead ([`crate::instance::resize_workload`]).
    pub fn update(&mut self, spec: WorkloadSpec, origin: Origin) -> bool {
        self.origin = origin;
        let live = self.spec.same_runtime(&spec);
        let resized = !live && self.spec.same_except_size(&spec);
        if !live && !resized {
            self.generation += 1;
            self.completed = None;
            self.boot_afresh();
        }
        self.spec = spec;
        // Those that are gone won't start from a snapshot any more.
        let replicas = self.spec.replicas;
        self.retain_resume(|slot| slot < replicas);
        resized
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DatabaseRecord {
    pub spec: DatabaseSpec,
    pub origin: Origin,
    /// While a backup is restored into it: the trash entry with the data
    /// being replaced, which comes back if the restore fails
    /// ([`crate::databases::backup::roll_back`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restoring: Option<String>,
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

/// A client someone gave access to (see `web::oauth`). Of its refresh tokens
/// only SHA-256 hashes (hex) are kept.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantRecord {
    pub id: String,
    /// The client's id: ownlab's own CLI's, or the URL of another's
    /// metadata.
    pub client_id: String,
    /// What the client called itself.
    pub client: String,
    pub scope: ownlab_api::auth::Scope,
    /// The passkey it was approved with.
    pub passkey: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_used: OffsetDateTime,
    /// The refresh token to use next.
    pub refresh: String,
    /// The one before, until the client is known to have the next.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    /// The secret that all of them start with: any but those two was used
    /// before. Grants from before there was one get it when they are renewed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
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
    pub snapshots: BTreeMap<Name, SnapshotRecord>,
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
    /// Projects as loaded, which the reconciler, DNS, S3 and others ask for
    /// all the time. Held while loading them, and what a write changes is
    /// dropped after its commit, so nothing outdated stays.
    cache: Arc<Mutex<Cache>>,
}

#[derive(Debug, Default)]
struct Cache {
    names: Option<Vec<Name>>,
    projects: HashMap<Name, Arc<Project>>,
}

fn key(kind: &str, project: &str, name: &str) -> String {
    format!("{kind}/{project}/{name}")
}

fn run_key(run: &JobRun) -> String {
    format!("run/{}/{}/{}", run.project, run.workload, run.id)
}

/// Remove every key that starts with `prefix`. Returns how many.
fn remove_all(table: &mut Table<'_>, prefix: &str) -> Result<usize> {
    let mut n = 0;
    // Keys are ASCII: nothing sorts between a prefix and this.
    let end = format!("{prefix}\u{7f}");
    table.retain_in(prefix..end.as_str(), |_, _| {
        n += 1;
        false
    })?;
    Ok(n)
}

/// What is in the store, and how it changes: the model is
/// `proofs/Ownlab/Store.lean`.
impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let db = Database::create(path).with_context(|| format!("opening {}", path.display()))?;
        let txn = db.begin_write()?;
        txn.open_table(TABLE)?;
        txn.commit()?;
        let store = Self {
            db: Arc::new(db),
            cache: Arc::default(),
        };
        crate::policy::migrate(&store.db, TABLE).context("moving networking rules to policies")?;
        crate::policy::migrate_tailnet(&store.db, TABLE)
            .context("taking the tailnet out of policies")?;
        Ok(store)
    }

    fn cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Change the table in one transaction, which an error undoes.
    fn write<T>(&self, f: impl FnOnce(&mut Table<'_>) -> Result<T>) -> Result<T> {
        let txn = self.db.begin_write()?;
        let out = f(&mut txn.open_table(TABLE)?)?;
        txn.commit()?;
        Ok(out)
    }

    /// Drop what is cached of a project a write changed.
    fn changed(&self, project: &Name) {
        let mut cache = self.cache();
        cache.projects.remove(project);
        cache.names = None;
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
        self.names(&mut self.cache())
    }

    fn names(&self, cache: &mut Cache) -> Result<Vec<Name>> {
        if let Some(names) = &cache.names {
            return Ok(names.clone());
        }
        let mut names = BTreeSet::new();
        for kind in [
            "network", "volume", "bucket", "secret", "workload", "database", "trash", "backup",
            "policy", "snapshot",
        ] {
            for (k, _) in self.scan(&format!("{kind}/"))? {
                names.extend(k.split('/').nth(1).and_then(|p| p.parse().ok()));
            }
        }
        let names: Vec<Name> = names.into_iter().collect();
        cache.names = Some(names.clone());
        Ok(names)
    }

    /// Every project with its resources.
    pub fn all(&self) -> Result<BTreeMap<Name, Arc<Project>>> {
        let mut cache = self.cache();
        self.names(&mut cache)?
            .into_iter()
            .map(|n| {
                let p = self.cached(&mut cache, &n)?;
                Ok((n, p))
            })
            .collect()
    }

    /// A project's resources (none if there is no such project).
    pub fn load_project(&self, project: &Name) -> Result<Arc<Project>> {
        self.cached(&mut self.cache(), project)
    }

    fn cached(&self, cache: &mut Cache, project: &Name) -> Result<Arc<Project>> {
        if let Some(p) = cache.projects.get(project) {
            return Ok(Arc::clone(p));
        }
        let p = Arc::new(self.read_project(project)?);
        // Only ones that exist: anyone may ask for names that don't.
        if *p != Project::default() {
            cache.projects.insert(project.clone(), Arc::clone(&p));
        }
        Ok(p)
    }

    fn read_project(&self, project: &Name) -> Result<Project> {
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
            snapshots: load(self, "snapshot", project)?,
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
        self.write(|table| {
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
            sync!(snapshots, "snapshot");
            for name in crate::daemon::deleted_workloads(old, new) {
                remove_all(table, &format!("run/{project}/{name}/"))?;
            }
            let k = key("policy", project.as_str(), "policy");
            if new.policy == PolicyRecord::default() {
                table.remove(k.as_str())?;
            } else if old.policy != new.policy {
                table.insert(k.as_str(), serde_json::to_string(&new.policy)?.as_str())?;
            }
            Ok(())
        })?;
        self.changed(project);
        Ok(())
    }

    /// Record that a replica of a workload's generation ran to completion.
    pub fn mark_completed(
        &self,
        project: &Name,
        workload: &Name,
        generation: u64,
        slot: u32,
    ) -> Result<()> {
        let k = key("workload", project.as_str(), workload.as_str());
        self.write(|table| {
            let current = table.get(k.as_str())?.map(|v| v.value().to_owned());
            if let Some(v) = current {
                let mut rec: WorkloadRecord = serde_json::from_str(&v)?;
                if rec.generation == generation {
                    let completed = rec.completed.filter(|c| c.generation == generation);
                    let mut completed = completed.unwrap_or(Completed {
                        generation,
                        slots: Some(BTreeSet::new()),
                    });
                    if let Some(slots) = &mut completed.slots {
                        slots.insert(slot);
                    }
                    rec.completed = Some(completed);
                    let v = serde_json::to_string(&rec)?;
                    table.insert(k.as_str(), v.as_str())?;
                }
            }
            Ok(())
        })?;
        self.changed(project);
        Ok(())
    }

    /// Record that a replica slot is about to run what `snapshot` holds, so
    /// that it doesn't start from it again. False if it isn't to any more.
    pub fn resumed(
        &self,
        project: &Name,
        workload: &Name,
        generation: u64,
        slot: u32,
        snapshot: &Name,
    ) -> Result<bool> {
        let k = key("workload", project.as_str(), workload.as_str());
        let resumed = self.write(|table| {
            let Some(v) = table.get(k.as_str())?.map(|v| v.value().to_owned()) else {
                return Ok(false);
            };
            let mut rec: WorkloadRecord = serde_json::from_str(&v)?;
            let is_to = |r: &Resume| r.snapshot == *snapshot && r.slots.contains(&slot);
            if rec.generation != generation || !rec.resume.as_ref().is_some_and(is_to) {
                return Ok(false);
            }
            rec.retain_resume(|s| s != slot);
            table.insert(k.as_str(), serde_json::to_string(&rec)?.as_str())?;
            Ok(true)
        })?;
        self.changed(project);
        Ok(resumed)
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
        self.write(|table| {
            if table.get(k.as_str())?.is_some() {
                return Ok(false);
            }
            table.insert(k.as_str(), serde_json::to_string(t)?.as_str())?;
            Ok(true)
        })
    }

    /// Remove a token; false if there was none.
    pub fn remove_registry_token(&self, name: &Name) -> Result<bool> {
        self.remove(&format!("registry-token/{name}"))
    }

    // ----- access grants -----

    pub fn grants(&self) -> Result<Vec<GrantRecord>> {
        Ok(self
            .scan_typed::<GrantRecord>("grant/")?
            .into_iter()
            .map(|(_, v)| v)
            .collect())
    }

    pub fn grant(&self, id: &str) -> Result<Option<GrantRecord>> {
        Ok(self.grants()?.into_iter().find(|g| g.id == id))
    }

    pub fn put_grant(&self, g: &GrantRecord) -> Result<()> {
        self.put(&format!("grant/{}", g.id), g)
    }

    pub fn remove_grant(&self, id: &str) -> Result<bool> {
        self.remove(&format!("grant/{id}"))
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
        self.put(&format!("passkey/{}", p.id), p)
    }

    /// Record the use of a passkey; false if it was removed meanwhile.
    pub fn update_passkey(&self, p: &PasskeyRecord) -> Result<bool> {
        let k = format!("passkey/{}", p.id);
        self.write(|table| {
            if table.get(k.as_str())?.is_none() {
                return Ok(false);
            }
            table.insert(k.as_str(), serde_json::to_string(p)?.as_str())?;
            Ok(true)
        })
    }

    /// Add a passkey only if there are none yet (the first one is
    /// registered without signing in); false if there are.
    pub fn add_first_passkey(&self, p: &PasskeyRecord) -> Result<bool> {
        self.write(|table| {
            if table.range("passkey/".."passkey0")?.next().is_some() {
                return Ok(false);
            }
            let k = format!("passkey/{}", p.id);
            table.insert(k.as_str(), serde_json::to_string(p)?.as_str())?;
            Ok(true)
        })
    }

    /// Remove a passkey; false if there is none with that id. Refuses to
    /// remove the only one.
    pub fn remove_passkey(&self, id: &str) -> Result<bool> {
        self.write(|table| {
            if table.remove(format!("passkey/{id}").as_str())?.is_none() {
                return Ok(false);
            }
            if table.range("passkey/".."passkey0")?.next().is_none() {
                bail!("this is the only passkey; register another before removing it");
            }
            Ok(true)
        })
    }

    /// Remove every passkey. Returns how many there were.
    pub fn remove_passkeys(&self) -> Result<usize> {
        self.remove_all("passkey/")
    }

    /// The web console's user handle (hex), created on first use.
    pub fn web_user(&self, new: impl FnOnce() -> String) -> Result<String> {
        self.write(|table| {
            let existing = table.get("web-user")?.map(|v| v.value().to_owned());
            if let Some(u) = existing {
                return Ok(u);
            }
            let u = new();
            table.insert("web-user", u.as_str())?;
            Ok(u)
        })
    }

    fn put(&self, key: &str, value: &impl Serialize) -> Result<()> {
        let value = serde_json::to_string(value)?;
        self.write(|table| {
            table.insert(key, value.as_str())?;
            Ok(())
        })
    }

    /// Remove a key; false if it wasn't there.
    fn remove(&self, key: &str) -> Result<bool> {
        self.write(|table| Ok(table.remove(key)?.is_some()))
    }

    /// Remove every key that starts with `prefix`. Returns how many.
    fn remove_all(&self, prefix: &str) -> Result<usize> {
        self.write(|table| remove_all(table, prefix))
    }

    // ----- database backups -----

    pub fn put_backup(&self, b: &BackupView) -> Result<()> {
        self.put(&format!("backup/{}/{}", b.project, b.id), b)?;
        self.changed(&b.project);
        Ok(())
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
        let removed = self.remove(&format!("backup/{project}/{id}"))?;
        self.changed(project);
        Ok(removed)
    }

    // ----- job runs -----

    /// Record a new run; false if its workload was deleted meanwhile.
    pub fn add_run(&self, run: &JobRun) -> Result<bool> {
        self.put_if(
            &key("workload", run.project.as_str(), run.workload.as_str()),
            run,
        )
    }

    /// Record what became of a run; false if it was forgotten meanwhile.
    pub fn update_run(&self, run: &JobRun) -> Result<bool> {
        self.put_if(&run_key(run), run)
    }

    /// Save a run if `there` is.
    fn put_if(&self, there: &str, run: &JobRun) -> Result<bool> {
        let value = serde_json::to_string(run)?;
        self.write(|table| {
            if table.get(there)?.is_none() {
                return Ok(false);
            }
            table.insert(run_key(run).as_str(), value.as_str())?;
            Ok(true)
        })
    }

    /// Runs of a workload, oldest first (run ids sort by time).
    pub fn runs(&self, project: &Name, workload: &Name) -> Result<Vec<JobRun>> {
        Ok(self
            .scan_typed::<JobRun>(&format!("run/{project}/{workload}/"))?
            .into_iter()
            .map(|(_, v)| v)
            .collect())
    }

    /// Forget what a deleted project leaves in the store besides its
    /// resources: job runs.
    pub fn delete_project_rest(&self, project: &Name) -> Result<()> {
        self.remove_all(&format!("run/{project}/"))?;
        Ok(())
    }

    pub fn delete_run(&self, run: &JobRun) -> Result<()> {
        self.remove(&run_key(run))?;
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
            drive: None,
        }
    }

    #[test]
    fn a_slot_starts_from_a_snapshot_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db.redb")).unwrap();
        let [project, w, s, other] = ["p", "w", "s", "t"].map(|n| n.parse::<Name>().unwrap());
        let spec: WorkloadSpec = serde_json::from_value(
            serde_json::json!({ "name": "w", "kind": "container", "image": "x" }),
        )
        .unwrap();
        let mut rec = WorkloadRecord::new(spec, Origin::Cli);
        rec.resume = Some(Resume {
            snapshot: s.clone(),
            slots: [0, 1].into(),
            afresh: false,
        });
        let mut p = Project::default();
        p.workloads.insert(w.clone(), rec);
        store
            .save_project(&project, &Project::default(), &p)
            .unwrap();

        let resumed =
            |generation, slot, s| store.resumed(&project, &w, generation, slot, s).unwrap();
        assert!(!resumed(2, 0, &s), "of another generation");
        assert!(!resumed(1, 0, &other), "from another snapshot");
        assert!(resumed(1, 0, &s));
        assert!(!resumed(1, 0, &s), "again");
        assert!(resumed(1, 1, &s));
        let p = store.load_project(&project).unwrap();
        assert_eq!(p.workloads[&w].resume, None);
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
                from: None,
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
        // What was loaded before the change isn't handed out again, nor is
        // the project once it is gone.
        assert_eq!(store.all().unwrap()[&project], loaded);
        // A project with only trash is still a project (its data is kept).
        assert_eq!(store.projects().unwrap(), vec![project.clone()]);
        // Exports never mention the trash.
        assert_eq!(loaded.to_manifest(&project).volumes, Vec::new());
        store
            .save_project(&project, &loaded, &Project::default())
            .unwrap();
        assert!(store.all().unwrap().is_empty());
    }

    /// What the model has of a record: a number, and whether it belongs to a
    /// database.
    fn record(text: &str) -> (u32, Option<Name>) {
        let data = text.trim_end_matches('d').parse().unwrap();
        let owner = text.ends_with('d').then(|| "db".parse().unwrap());
        (data, owner)
    }

    fn all_there(store: &Store) -> String {
        let mut out: [Vec<String>; 3] = Default::default();
        let mark = |owner: &Option<Name>| if owner.is_some() { "d" } else { "" };
        for (p, project) in store.all().unwrap() {
            for (n, v) in &project.volumes {
                let (size, d) = (v.spec.size.as_u64(), mark(&v.database));
                out[0].push(format!("volume/{p}/{n}={size}{d}"));
            }
            for (n, w) in &project.workloads {
                let (cpus, d) = (w.spec.cpus, mark(&w.database));
                out[1].push(format!("workload/{p}/{n}={cpus}{d}"));
            }
        }
        // Of deleted projects, too.
        for p in ["a", "a-b", "b"].map(|p| p.parse().unwrap()) {
            for w in ["a", "a-b", "w"].map(|w| w.parse().unwrap()) {
                for r in store.runs(&p, &w).unwrap() {
                    let code = r.exit_code.unwrap();
                    out[2].push(format!("run/{p}/{w}/{}={code}", r.id));
                }
            }
        }
        out.concat().join(",")
    }

    /// The model is `proofs/Ownlab/Store.lean`.
    #[test]
    fn stores_as_the_model_says() {
        let dir = tempfile::tempdir().unwrap();
        let mut stores = 0;
        let mut store = None;
        for line in include_str!("../testdata/store.txt").lines().skip(2) {
            let l: Vec<&str> = line.split(' ').collect();
            if l[0] == "new" {
                stores += 1;
                store = Some(Store::open(&dir.path().join(format!("{stores}.redb"))).unwrap());
                continue;
            }
            let store = store.as_ref().unwrap();
            if l[0] == ">" {
                let expected = if l[1] == "none" { "" } else { l[1] };
                assert_eq!(all_there(store), expected);
                continue;
            }
            let project: Name = l[1].parse().unwrap();
            if l[0] == "save" {
                let old = store.load_project(&project).unwrap();
                let mut new = Project::default();
                for entry in l[2].split(',').filter(|e| *e != "none") {
                    let (key, value) = entry.split_once('=').unwrap();
                    let (kind, name) = key.split_once('/').unwrap();
                    let (data, database) = record(value);
                    if kind == "volume" {
                        let spec = VolumeSpec {
                            size: bytesize::ByteSize(data.into()),
                            ..volume(name)
                        };
                        let rec = VolumeRecord {
                            spec,
                            origin: Origin::Cli,
                            database,
                            from: None,
                        };
                        new.volumes.insert(name.parse().unwrap(), rec);
                    } else {
                        let spec = serde_json::json!({
                            "name": name, "kind": "container", "image": "x", "cpus": data
                        });
                        let spec = serde_json::from_value(spec).unwrap();
                        let mut rec = WorkloadRecord::new(spec, Origin::Cli);
                        rec.database = database;
                        new.workloads.insert(name.parse().unwrap(), rec);
                    }
                }
                store.save_project(&project, &old, &new).unwrap();
                continue;
            }
            let run = JobRun {
                id: l[3].to_owned(),
                project,
                workload: l[2].parse().unwrap(),
                instance: None,
                trigger: ownlab_api::api::RunTrigger::Schedule,
                status: ownlab_api::api::RunStatus::Failed,
                started_at: OffsetDateTime::UNIX_EPOCH,
                finished_at: None,
                exit_code: Some(l[4].parse().unwrap()),
            };
            match l[0] {
                "add" => store.add_run(&run).unwrap(),
                "update" => store.update_run(&run).unwrap(),
                other => panic!("{other}"),
            };
        }
    }
}
