//! Observed state reported by the daemon, and the result of `apply`/`diff`.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::name::Name;
use crate::resource::WorkloadKind;

/// Kinds of top-level resources.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum ResourceKind {
    Network,
    Volume,
    Bucket,
    Secret,
    Workload,
    Database,
    Policy,
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Network => "network",
            Self::Volume => "volume",
            Self::Bucket => "bucket",
            Self::Secret => "secret",
            Self::Workload => "workload",
            Self::Database => "database",
            Self::Policy => "policy",
        })
    }
}

/// Lifecycle state of a single instance of a workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum InstanceState {
    Pending,
    Pulling,
    Starting,
    Running,
    Stopping,
    Exited,
    Failed,
}

/// One running (or recently exited) instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InstanceStatus {
    #[schemars(with = "String", extend("format" = "uuid"))]
    pub id: Uuid,
    /// Short name, e.g. `api-7f3k2`. Used in DNS and identity tokens.
    pub name: String,
    pub project: Name,
    pub workload: Name,
    pub kind: WorkloadKind,
    pub state: InstanceState,
    pub addresses: Vec<InstanceAddress>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<crate::Timestamp>")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Number of times this replica slot has been restarted.
    #[serde(default)]
    pub restarts: u32,
}

/// An instance's address on one network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InstanceAddress {
    pub network: Name,
    pub ip: IpAddr,
}

/// One planned change from `ownlab diff` / `ownlab apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PlannedChange {
    pub kind: ResourceKind,
    pub name: Name,
    pub action: ChangeAction,
    /// Human-readable field-level details, e.g. `replicas: 1 -> 2`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ChangeAction {
    Create,
    Update,
    /// The change cannot be applied in place (e.g. kind changed).
    Replace,
    Delete,
}

/// Something that happened, for `ownlab events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Event {
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub time: OffsetDateTime,
    pub project: Name,
    /// `instance`, `workload`, `network`, `volume`, `bucket`, `secret`, or `job`.
    pub kind: String,
    pub name: String,
    /// The workload an instance or job run belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<Name>,
    /// What happened, e.g. `created`, `running`, `exited`, `updated`.
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// How much a record of ownlab's own log matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        })
    }
}

/// Something ownlab itself logged, for `ownlab system-log`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LogRecord {
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "crate::Timestamp")]
    pub time: OffsetDateTime,
    pub level: LogLevel,
    /// The part of ownlab it comes from, e.g. `ownlab_daemon::instance`.
    pub target: String,
    pub message: String,
    /// What else was said about it, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
}

/// Resource usage of one running instance (cumulative counters; clients
/// compute rates from two samples).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct InstanceStats {
    pub project: Name,
    pub workload: Name,
    pub instance: String,
    pub kind: WorkloadKind,
    pub state: InstanceState,
    pub cpus: u32,
    /// Configured guest memory, bytes.
    pub memory: u64,
    /// Host CPU time used by the VMM process (all vCPUs), seconds.
    pub cpu_seconds: f64,
    /// Resident memory of the VMM process: guest memory actually touched.
    pub rss: u64,
    /// Bytes received by the guest.
    pub net_rx: u64,
    /// Bytes sent by the guest.
    pub net_tx: u64,
    pub disk_read: u64,
    pub disk_write: u64,
    /// Times this instance's replica slot has been restarted.
    #[serde(default)]
    pub restarts: u32,
}

/// The daemon's Tailscale node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TailscaleStatus {
    pub enabled: bool,
    /// tailscaled's backend state: `NeedsLogin`, `Running`, ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Open this to add the node to a tailnet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertised_routes: Vec<String>,
    /// Advertised routes the tailnet admin has approved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_routes: Vec<String>,
    /// Workloads served as Tailscale Services.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<TailnetServiceStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A workload served as a Tailscale Service.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TailnetServiceStatus {
    /// `svc:<name>`.
    pub name: String,
    pub project: String,
    pub workload: String,
    /// Its DNS name on the tailnet, e.g. `grafana.tail1234.ts.net`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_name: Option<String>,
    /// Its tailnet addresses. Empty until the tailnet has approved this
    /// node as a host of the Service (which must be defined there first).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    /// `https:443:3000`, ...
    pub endpoints: Vec<String>,
    /// Running instances connections go to.
    pub instances: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
