//! Request and response bodies of the daemon's REST API.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::manifest::Manifest;
use crate::name::Name;
use crate::net::{EgressRule, PortSpec};
use crate::resource::{AllowRule, BucketGrant, BucketSpec, NetworkSpec, VolumeSpec, WorkloadSpec};
use crate::status::{InstanceStatus, PlannedChange};

/// Who last wrote a resource.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    #[default]
    Cli,
    Apply,
}

/// Error body returned with every non-2xx response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
}

/// `GET /v1/info`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub version: String,
    pub data_dir: String,
    /// OIDC issuer of workload identity tokens.
    pub issuer: String,
    /// S3 endpoint reachable from the host, if published.
    pub s3_endpoint: Option<String>,
}

// ---------------------------------------------------------------------------
// Workloads
// ---------------------------------------------------------------------------

/// A workload with its observed instances.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkloadView {
    pub project: Name,
    pub spec: WorkloadSpec,
    /// Stopped by `ownlab stop`: desired replicas are ignored until `start`.
    pub stopped: bool,
    /// Ran to completion (its restart policy doesn't restart it); it is not
    /// started again until it changes or is started.
    #[serde(default)]
    pub completed: bool,
    pub origin: Origin,
    pub instances: Vec<InstanceStatus>,
    /// Next scheduled run, for jobs.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub next_run: Option<OffsetDateTime>,
    /// Problems that don't stop the workload, e.g. a published port the
    /// host couldn't bind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Incremental changes to a workload, used by imperative commands such as
/// `ownlab bucket grant` and `ownlab network allow`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum WorkloadPatch {
    AddEgress { rule: EgressRule },
    RemoveEgress { rule: EgressRule },
    AddAllow { rule: AllowRule },
    RemoveAllow { rule: AllowRule },
    GrantBucket { grant: BucketGrant },
    RevokeBucket { bucket: Name },
    AddTailnet { port: PortSpec },
    RemoveTailnet { port: PortSpec },
}

/// Query parameters of the exec upgrade endpoint.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkView {
    pub project: Name,
    pub spec: NetworkSpec,
    /// The subnet in use (allocated if the spec didn't set one).
    pub subnet: ipnet::Ipv4Net,
    pub origin: Origin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeView {
    pub project: Name,
    pub spec: VolumeSpec,
    pub attached_to: Option<String>,
    pub origin: Origin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashedView {
    pub project: Name,
    /// Identifies this entry (a name can be deleted more than once).
    pub id: String,
    pub resource: TrashedResource,
    #[serde(with = "time::serde::rfc3339")]
    pub deleted_at: OffsetDateTime,
    /// Deleted by a CLI/API call or by `ownlab apply --prune`.
    pub deleted_by: Origin,
    /// Bytes the kept data takes on the host.
    pub bytes: u64,
}

/// `POST /v1/projects/{p}/trash/{id}/restore`
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RestoreRequest {
    /// Restore under this name instead of the original one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Name>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretView {
    pub project: Name,
    pub name: Name,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// `PUT /v1/projects/{p}/secrets/{name}`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretValue {
    pub value: String,
}

// ---------------------------------------------------------------------------
// Declarative
// ---------------------------------------------------------------------------

/// `POST /v1/apply`
#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyResponse {
    pub changes: Vec<PlannedChange>,
    pub applied: bool,
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunTrigger {
    Schedule,
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRun {
    pub id: String,
    pub project: Name,
    pub workload: Name,
    pub instance: Option<String>,
    pub trigger: RunTrigger,
    pub status: RunStatus,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    pub exit_code: Option<i32>,
}

/// S3 credentials (admin or workload-scoped).
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub expiration: Option<OffsetDateTime>,
    pub endpoint: String,
    pub region: String,
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// `GET /v1/registry`
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryView {
    pub name: String,
    /// Tag and manifest digest.
    pub tags: Vec<(String, String)>,
    /// Manifests stored, tagged or not.
    pub manifests: usize,
}

/// `POST /v1/registry/tokens`
#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryTokenView {
    pub name: Name,
    pub push: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
}

/// A new token: the secret is shown this once, never stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryTokenCreated {
    pub token: RegistryTokenView,
    pub secret: String,
    pub endpoints: Vec<String>,
}

/// `POST /v1/registry/gc`
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct RegistryGcReport {
    pub blobs: u64,
    pub bytes: u64,
}
