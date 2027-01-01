//! Request and response bodies of the daemon's REST API.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::manifest::Manifest;
use crate::name::Name;
use crate::policy::{Policy, PolicyError};
use crate::resource::{BucketSpec, DatabaseSpec, VolumeSpec, WorkloadKind, WorkloadSpec};
use crate::status::{InstanceStatus, PlannedChange};

/// Who last wrote a resource.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    #[default]
    Cli,
    Apply,
}

/// Error body returned with every non-2xx response.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ErrorBody {
    pub error: String,
}

/// `GET /v1/info`
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DaemonInfo {
    pub version: String,
    pub data_dir: String,
    /// OIDC issuer of workload identity tokens.
    pub issuer: String,
    /// S3 endpoint reachable from the host, if published.
    pub s3_endpoint: Option<String>,
    /// The host's CPU architecture (`x86_64`, `aarch64`): VM disk images
    /// must be built for it.
    #[serde(default)]
    pub arch: String,
    /// Whether the host has drives to manage (`/v1/drives`): it runs ownlab
    /// OS.
    #[serde(default)]
    pub drives: bool,
}

/// `GET /v1/drives`: the disks of a host that runs ownlab OS, besides the
/// one the OS is on.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DrivesView {
    pub drives: Vec<DriveView>,
    /// What to do at the machine for the drive being set up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DriveView {
    /// The drive's until it is unplugged; empty if it is missing.
    pub id: String,
    /// The kernel's name for it, e.g. `sdb`.
    pub device: String,
    /// What it was called when it was set up; empty if it wasn't.
    pub name: String,
    pub model: String,
    pub serial: String,
    pub size: u64,
    pub state: DriveState,
    /// What is on a drive that is used for something else.
    pub contents: String,
    pub error: String,
    /// Bytes left on a drive that is ready.
    pub free: u64,
    pub encrypted: bool,
    /// How often, since the host started, it returned something else than
    /// was written to it.
    pub corrupted: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DriveState {
    /// It has nothing on it.
    Blank,
    /// It has something on it that isn't ownlab's.
    Used,
    /// It waits for someone at the machine, or is being formatted.
    SettingUp,
    /// It can store volumes.
    Ready,
    /// It is one of ownlab's, but isn't open.
    Locked,
    /// It was set up, but isn't connected.
    Missing,
    Failed,
}

/// `POST /v1/drives/{id}/setup`
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DriveSetup {
    /// What volumes call it: up to 20 characters.
    pub name: Name,
}

/// `GET /v1/config`: the daemon's settings, as `config.toml` has them.
/// `PATCH` takes changes by name (`{"registry.enabled": true}`; `null`
/// removes one); `POST /v1/restart` applies them.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConfigView {
    pub file: String,
    pub settings: serde_json::Value,
    /// The running daemon was started with other settings.
    pub restart_needed: bool,
    /// Why the file can't be used; `settings` are then the running ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Workloads
// ---------------------------------------------------------------------------

/// A workload with its observed instances.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WorkloadView {
    pub project: Name,
    pub spec: WorkloadSpec,
    /// Stopped by `ownlab stop`: desired replicas are ignored until `start`.
    pub stopped: bool,
    /// Nobody uses it, so its instances are stopped until the next
    /// connection (`idle` in its spec).
    #[serde(default)]
    pub asleep: bool,
    /// Ran to completion (its restart policy doesn't restart it); it is not
    /// started again until it changes or is started.
    #[serde(default)]
    pub completed: bool,
    pub origin: Origin,
    /// The database this workload runs, if it is one's server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Name>,
    pub instances: Vec<InstanceStatus>,
    /// Next scheduled run, for jobs.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::Timestamp>")]
    pub next_run: Option<OffsetDateTime>,
    /// Problems that don't stop the workload, e.g. a published port the
    /// host couldn't bind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// A project's policy (see [`crate::policy`]).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PolicyView {
    pub project: Name,
    pub source: String,
    /// The IPv6 /64 the project's instances get addresses from (out of
    /// the host's prefix, which the tailnet routes), once it has any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub subnet: Option<ipnet::Ipv6Net>,
    #[serde(default)]
    pub origin: Origin,
}

/// Body of `PUT .../policy` and `POST .../policy/parse`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PolicySource {
    pub source: String,
}

/// What a policy text means, for editors: the rules that parse, and the
/// problems with the rest (syntax, and names the project doesn't have).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PolicyParse {
    pub policy: Policy,
    pub errors: Vec<PolicyError>,
}

/// Query parameters of the exec upgrade endpoint.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ExecParams {
    /// JSON-encoded argv (query strings can't carry lists nicely).
    pub argv: String,
    #[serde(default)]
    pub tty: bool,
    /// Instance name; defaults to the first running instance.
    #[serde(default)]
    pub instance: Option<String>,
}

/// Query parameters of the logs endpoint.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct LogParams {
    #[serde(default)]
    pub follow: bool,
    #[serde(default)]
    pub instance: Option<String>,
    /// Show the serial console (kernel + init) instead of application output.
    #[serde(default)]
    pub serial: bool,
    /// The instance before the newest one (e.g. one that crashed and was
    /// replaced).
    #[serde(default)]
    pub previous: bool,
}

// ---------------------------------------------------------------------------
// Other resources
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VolumeView {
    pub project: Name,
    pub spec: VolumeSpec,
    pub attached_to: Option<String>,
    pub origin: Origin,
    /// The database whose data it holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Name>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BucketView {
    pub project: Name,
    pub spec: BucketSpec,
    pub objects: u64,
    pub bytes: u64,
    /// Workloads holding a grant: (workload, access).
    pub grants: Vec<(Name, crate::resource::Access)>,
    pub origin: Origin,
}

/// A volume or bucket that was deleted: its data is kept until it is
/// purged, and it can be restored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum TrashedResource {
    Volume(VolumeSpec),
    Bucket(BucketSpec),
}

impl TrashedResource {
    pub fn name(&self) -> &Name {
        match self {
            Self::Volume(v) => &v.name,
            Self::Bucket(b) => &b.name,
        }
    }

    /// `volume` or `bucket`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Volume(_) => "volume",
            Self::Bucket(_) => "bucket",
        }
    }
}

/// An entry of a project's trash.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TrashedView {
    pub project: Name,
    /// Identifies this entry (a name can be deleted more than once).
    pub id: String,
    pub resource: TrashedResource,
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub deleted_at: OffsetDateTime,
    /// Deleted by a CLI/API call or by `ownlab apply --prune`.
    pub deleted_by: Origin,
    /// Bytes the kept data takes on the host.
    pub bytes: u64,
}

/// `POST /v1/projects/{p}/trash/{id}/restore`
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct RestoreRequest {
    /// Restore under this name instead of the original one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Name>,
}

/// A saved instance: its disks, its volumes, and its memory.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotView {
    pub project: Name,
    pub name: Name,
    pub workload: Name,
    pub kind: WorkloadKind,
    /// The instance it was taken of.
    pub instance: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub created_at: OffsetDateTime,
    /// The volumes saved with it.
    pub volumes: Vec<Name>,
    /// Bytes it takes on the host.
    pub bytes: u64,
}

/// `POST /v1/projects/{p}/snapshots`
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TakeSnapshot {
    pub workload: Name,
    /// What to call it; the workload's name and a random suffix by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Name>,
    /// Which instance, if the workload has several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

/// `POST /v1/projects/{p}/workloads/{name}/fork` and
/// `POST /v1/projects/{p}/snapshots/{name}/fork`
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForkRequest {
    /// The new workload's name.
    pub name: Name,
    /// Which instance to fork, if the workload has several. (A snapshot is
    /// of one already.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecretView {
    pub project: Name,
    pub name: Name,
    /// The database that owns it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Name>,
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub updated_at: OffsetDateTime,
}

/// `PUT /v1/projects/{p}/secrets/{name}`
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecretValue {
    pub value: String,
}

// ---------------------------------------------------------------------------
// Databases
// ---------------------------------------------------------------------------

/// A managed database with its server's state.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DatabaseView {
    pub project: Name,
    pub spec: DatabaseSpec,
    pub origin: Origin,
    /// `running`, `starting`, `stopped`, `failed`, ... (of its instance), or
    /// `restoring` while a backup is being restored.
    pub state: String,
    /// The server's instance, while it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Stopped by `ownlab stop`.
    #[serde(default)]
    pub stopped: bool,
    /// Where to connect, from the project and the tailnet: `<name>.<project>.ownlab.internal`.
    pub host: String,
    pub port: u16,
    /// Server version, once the daemon has connected to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Bytes the data volume takes on the host.
    #[serde(default)]
    pub volume_bytes: u64,
    /// Backups kept for it, and their bytes.
    #[serde(default)]
    pub backups: usize,
    #[serde(default)]
    pub backup_bytes: u64,
    /// The newest successful backup.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::Timestamp>")]
    pub last_backup: Option<OffsetDateTime>,
    /// Next scheduled backup.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::Timestamp>")]
    pub next_backup: Option<OffsetDateTime>,
    /// A backup or restore in progress: `backup` or `restore`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busy: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// `GET /v1/projects/{p}/databases/{name}/credentials`
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DatabaseCredentials {
    pub user: String,
    pub password: String,
    pub database: String,
    pub host: String,
    pub port: u16,
    /// `postgres://user:password@host:port/database`, as workloads see it.
    pub url: String,
    /// The secrets workloads can reference for them.
    pub password_secret: Name,
    pub url_secret: Name,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BackupStatus {
    Running,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BackupTrigger {
    Schedule,
    Manual,
    /// Taken right before a restore replaced the database's data.
    PreRestore,
}

/// A backup of a database: a logical dump of every database in its server
/// (`pg_dump` per database, plus roles from `pg_dumpall --globals-only`),
/// taken while it runs. Backups outlive the database they were taken from
/// and can be restored into any database of the project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackupView {
    pub id: String,
    pub project: Name,
    /// The database resource it was taken from.
    pub database: Name,
    pub status: BackupStatus,
    pub trigger: BackupTrigger,
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub started_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::Timestamp>")]
    pub finished_at: Option<OffsetDateTime>,
    /// Bytes stored.
    #[serde(default)]
    pub bytes: u64,
    /// The databases in the dump.
    #[serde(default)]
    pub databases: Vec<String>,
    /// Version of the server it was taken from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `POST /v1/projects/{p}/databases/{name}/restore`
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RestoreBackupRequest {
    /// The backup to restore; any backup of the project, of this database
    /// or another one.
    pub backup: String,
}

/// What a restore did.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RestoreReport {
    /// The trash entry holding the data the database had before (`ownlab
    /// volume restore` brings it back).
    pub previous_data: String,
    /// A backup of the data it had before, if it was running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_restore_backup: Option<String>,
    /// Problems `pg_restore` and `psql` reported (the restore went on).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// A point of a database's time series (rates are per second over the
/// interval before `time`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DatabaseSample {
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub time: OffsetDateTime,
    /// Committed and rolled back transactions per second.
    pub commits: f64,
    pub rollbacks: f64,
    /// Share of block reads served from shared buffers, 0..1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit: Option<f64>,
    /// Rows read (returned) and written (inserted + updated + deleted) per
    /// second.
    pub rows_read: f64,
    pub rows_written: f64,
    /// WAL bytes written per second.
    pub wal_bytes: f64,
    /// Temporary-file bytes per second (queries spilling to disk).
    pub temp_bytes: f64,
    pub deadlocks: f64,
    /// Client connections by state, and the limit.
    pub active: u32,
    pub idle: u32,
    pub idle_in_transaction: u32,
    /// Sessions waiting on a lock.
    pub waiting: u32,
    pub max_connections: u32,
    /// Bytes of all databases.
    pub size: u64,
}

/// `GET /v1/projects/{p}/databases/{name}/stats`
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct DatabaseStats {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::Timestamp>")]
    pub started_at: Option<OffsetDateTime>,
    /// Newest last, about one per 10 seconds for the last hour.
    #[serde(default)]
    pub history: Vec<DatabaseSample>,
    #[serde(default)]
    pub databases: Vec<DbDatabase>,
    /// Sessions not idle, longest running first.
    #[serde(default)]
    pub activity: Vec<DbSession>,
    /// The largest tables of each database.
    #[serde(default)]
    pub tables: Vec<DbTable>,
    /// From `pg_stat_statements`, when it is loaded: by total time.
    #[serde(default)]
    pub statements: Vec<DbStatement>,
    /// Why `statements` is empty, if it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statements_note: Option<String>,
    /// Settings worth knowing (`shared_buffers`, `max_connections`, ...).
    #[serde(default)]
    pub settings: Vec<(String, String)>,
    /// Checkpoints since the stats were reset: timed, requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoints: Option<(u64, u64)>,
    /// Age of the oldest transaction ID (wraparound at about 2 billion).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xid_age: Option<u64>,
    /// Why there are no live stats (not running, can't connect, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DbDatabase {
    pub name: String,
    pub size: u64,
    pub connections: u32,
    pub commits: u64,
    pub rollbacks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit: Option<f64>,
    pub deadlocks: u64,
    pub temp_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DbSession {
    pub pid: i32,
    pub database: Option<String>,
    pub user: Option<String>,
    pub client: Option<String>,
    pub application: Option<String>,
    pub state: Option<String>,
    /// e.g. `Lock: transactionid`.
    pub wait: Option<String>,
    /// Seconds since the current query (or transaction, when idle in one)
    /// started.
    pub seconds: Option<f64>,
    pub query: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DbTable {
    pub database: String,
    /// `schema.table`.
    pub name: String,
    /// Bytes with indexes and TOAST.
    pub size: u64,
    pub rows: i64,
    pub dead_rows: i64,
    pub seq_scans: i64,
    pub index_scans: i64,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::Timestamp>")]
    pub last_vacuum: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::Timestamp>")]
    pub last_analyze: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DbStatement {
    pub database: Option<String>,
    pub query: String,
    pub calls: i64,
    /// Milliseconds.
    pub total_ms: f64,
    pub mean_ms: f64,
    pub rows: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit: Option<f64>,
}

// ---------------------------------------------------------------------------
// Declarative
// ---------------------------------------------------------------------------

/// `POST /v1/apply`
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ApplyRequest {
    pub manifest: Manifest,
    /// Secret values resolved on the client (`from_env` / `from_file`).
    #[serde(default)]
    pub secrets: BTreeMap<Name, String>,
    #[serde(default)]
    pub prune: bool,
    /// Only compute the plan.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ApplyResponse {
    pub changes: Vec<PlannedChange>,
    pub applied: bool,
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RunStatus {
    Running,
    Succeeded,
    Failed,
    TimedOut,
    /// Skipped because the previous run was still going (`forbid`).
    Skipped,
    /// Stopped before it finished: replaced by a newer run (`replace`) or
    /// stopped by hand.
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RunTrigger {
    Schedule,
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JobRun {
    pub id: String,
    pub project: Name,
    pub workload: Name,
    pub instance: Option<String>,
    pub trigger: RunTrigger,
    pub status: RunStatus,
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub started_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::Timestamp>")]
    pub finished_at: Option<OffsetDateTime>,
    pub exit_code: Option<i32>,
}

/// S3 credentials (admin or workload-scoped).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<crate::Timestamp>")]
    pub expiration: Option<OffsetDateTime>,
    pub endpoint: String,
    pub region: String,
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// `GET /v1/registry`
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct RegistryStatus {
    /// `[registry] enabled` in `config.toml`.
    pub enabled: bool,
    /// Where clients reach it, e.g. `localhost:5000` and the tailnet name.
    /// Image references may start with any of these, or with
    /// `registry.ownlab.internal`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    /// Pulls without a token are allowed.
    #[serde(default)]
    pub anonymous_pull: bool,
    /// Why it isn't served on the tailnet, if it should be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet_error: Option<String>,
    /// Bytes of all stored blobs.
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub repositories: Vec<RepositoryView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RepositoryView {
    pub name: String,
    /// Tag and manifest digest.
    pub tags: Vec<(String, String)>,
    /// Manifests stored, tagged or not.
    pub manifests: usize,
}

/// `POST /v1/registry/tokens`
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RegistryTokenSpec {
    pub name: Name,
    /// May push (and delete) as well as pull.
    #[serde(default)]
    pub push: bool,
    /// Repositories it covers: names, `prefix/*`, or `*`. Empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<String>,
    /// Stops working after this long.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<crate::resource::Duration>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RegistryTokenView {
    pub name: Name,
    pub push: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::Timestamp>")]
    pub expires_at: Option<OffsetDateTime>,
}

/// A new token: the secret is shown this once, never stored.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RegistryTokenCreated {
    pub token: RegistryTokenView,
    pub secret: String,
    pub endpoints: Vec<String>,
}

/// `POST /v1/registry/gc`
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema)]
pub struct RegistryGcReport {
    pub blobs: u64,
    pub bytes: u64,
}
