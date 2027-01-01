//! Resource specifications: the desired state of networks, volumes, buckets,
//! secrets, and workloads.
//!
//! These are the same types whether they come from `ownlab.toml` or from an
//! imperative CLI call: both end up as desired state in the daemon's store.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use bytesize::ByteSize;
use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::name::Name;
use crate::net::{EgressRule, PortMapping, ServiceEndpoint};
use crate::policy::Flow;

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

/// A project's network: the subnet its instances get addresses from.
/// Every project has one, made by the daemon; who may talk to whom is the
/// project's [policy](crate::policy).
///
/// Unknown fields are accepted: records from before policies have a
/// `policy` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NetworkSpec {
    pub name: Name,
    /// Subnet for IPAM. If omitted, ownlab allocates one from its pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub subnet: Option<IpNet>,
}

// ---------------------------------------------------------------------------
// Volume, bucket, secret
// ---------------------------------------------------------------------------

/// A persistent block volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VolumeSpec {
    pub name: Name,
    #[serde(with = "crate::size")]
    #[schemars(with = "crate::size::Size")]
    pub size: ByteSize,
    /// The drive it is stored on, on a host that runs ownlab OS; the host's
    /// own disk by default. Fixed when the volume is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive: Option<Name>,
}

/// An S3 bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BucketSpec {
    pub name: Name,
    #[serde(
        default,
        with = "crate::size::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<crate::size::Size>")]
    pub quota: Option<ByteSize>,
}

/// A secret. Manifests never contain secret values: they name a source
/// that `ownlab apply` reads on the client side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretSpec {
    pub name: Name,
    /// Read the value from this environment variable of `ownlab apply`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_env: Option<String>,
    /// Read the value from this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_file: Option<String>,
}

// ---------------------------------------------------------------------------
// Workload
// ---------------------------------------------------------------------------

/// How a workload is run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum WorkloadKind {
    /// An OCI image booted in a microVM with ownlab's guest init.
    Container,
    /// A full VM booted from a disk image.
    Vm,
}

impl fmt::Display for WorkloadKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Container => "container",
            Self::Vm => "vm",
        })
    }
}

/// What to do when an instance exits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    Never,
    #[default]
    OnFailure,
    Always,
}

/// What a scheduled job does if its previous run is still going.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ConcurrencyPolicy {
    Allow,
    #[default]
    Forbid,
    Replace,
}

/// Access level of a bucket grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    Read,
    Write,
    ReadWrite,
}

/// A Tailscale Service (`svc:<name>`) a workload is served as: tailscaled
/// answers on the Service's tailnet address and proxies to the workload's
/// instances. The Service must be defined in the tailnet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    /// The Service's name, without `svc:`.
    pub name: Name,
    pub endpoints: Vec<ServiceEndpoint>,
    /// App capabilities (from the tailnet policy's grants) to pass to HTTP
    /// and HTTPS endpoints, in the `Tailscale-App-Capabilities` header.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_caps: Vec<String>,
}

/// A workload: a container or VM, long-running or scheduled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkloadSpec {
    pub name: Name,
    pub kind: WorkloadKind,
    /// OCI reference for containers; URL or local path of a disk image for
    /// VMs.
    pub image: String,

    /// Overrides the image entrypoint (containers only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<Vec<String>>,
    /// Overrides the image command (containers only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,

    #[serde(default = "default_cpus")]
    pub cpus: u32,
    #[serde(with = "crate::size", default = "default_memory")]
    #[schemars(with = "crate::size::Size")]
    pub memory: ByteSize,
    #[serde(default = "default_replicas")]
    pub replicas: u32,
    #[serde(default)]
    pub restart: RestartPolicy,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, EnvValue>,
    /// Secrets made available through the metadata service (in addition to
    /// any referenced from `env`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<Name>,

    // --- networking ---
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortMapping>,
    /// The fields below are derived from the project's policy by the daemon
    /// (never written in a manifest or stored): the networks it joins (the
    /// project's one), the connections it may open to other workloads, its
    /// egress, and its bucket grants.
    #[serde(skip)]
    pub networks: Vec<Name>,
    #[serde(skip)]
    pub flows: Vec<Flow>,
    #[serde(skip)]
    pub egress: Vec<EgressRule>,
    #[serde(skip)]
    pub buckets: Vec<BucketGrant>,
    /// Serve the workload on the tailnet as a Tailscale Service, so the
    /// tailnet policy can grant access to it by name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceSpec>,

    // --- storage ---
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<Mount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch: Option<ScratchSpec>,
    /// Disk and network throughput limits.
    #[serde(default, skip_serializing_if = "Limits::is_unlimited")]
    pub limits: Limits,

    // --- nested containers (containers only) ---
    /// Prepare the guest for running containers itself (Docker, Podman,
    /// ...): load the bridge, veth, and netfilter kernel modules they need.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nested_containers: bool,
    /// Unix sockets inside the guest made available on the host, e.g. a
    /// Docker daemon's API socket.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sockets: Vec<SocketSpec>,

    // --- scheduling ---
    /// Cron expression. If set, the workload is a job that runs to completion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    /// IANA time zone for `schedule`. Defaults to the host's zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default)]
    pub concurrency: ConcurrencyPolicy,
    /// Kill a run after this long, e.g. `"30m"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
    /// Number of past runs to keep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<u32>,

    /// Stop it after this long without connections, e.g. `"10m"`, and start it
    /// again for the next one, which waits until it is up. Needs something
    /// that wakes it: a published port or a Tailscale Service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle: Option<Duration>,

    // --- VM only (except user_data) ---
    /// Root disk size (VMs only). The base image is grown to this size.
    #[serde(
        default,
        with = "crate::size::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<crate::size::Size>")]
    pub disk: Option<ByteSize>,
    /// SSH public keys injected through cloud-init (VMs only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_keys: Vec<String>,
    /// User data. Every workload can read it from the metadata service at
    /// `/v1/user-data`. VMs also get it as cloud-init user-data (combined
    /// with `ssh_keys` when both are set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_data: Option<String>,
}

impl WorkloadSpec {
    /// Equal apart from network policy (the tailnet's and the Tailscale
    /// Service's included) and bucket grants, which apply to running
    /// instances without replacing them, and the replica count,
    /// job history, and idle time, which only change how many instances or
    /// runs are kept.
    pub fn same_runtime(&self, other: &Self) -> bool {
        let strip = |s: &Self| Self {
            networks: Vec::new(),
            flows: Vec::new(),
            egress: Vec::new(),
            service: None,
            buckets: Vec::new(),
            replicas: 0,
            history: None,
            idle: None,
            ..s.clone()
        };
        strip(self) == strip(other)
    }

    /// The spec as written: without what the daemon derives from the
    /// project's policy.
    #[must_use]
    pub fn declared(&self) -> Self {
        Self {
            networks: Vec::new(),
            flows: Vec::new(),
            egress: Vec::new(),
            buckets: Vec::new(),
            ..self.clone()
        }
    }

    /// Equal apart from what [`same_runtime`](Self::same_runtime) ignores
    /// and the vCPU count and memory, which running instances can be
    /// resized to without a restart.
    pub fn same_except_size(&self, other: &Self) -> bool {
        let strip = |s: &Self| Self {
            cpus: 0,
            memory: ByteSize(0),
            ..s.clone()
        };
        strip(self).same_runtime(&strip(other))
    }
}

fn default_cpus() -> u32 {
    1
}

fn default_memory() -> ByteSize {
    ByteSize::mib(512)
}

fn default_replicas() -> u32 {
    1
}

impl WorkloadSpec {
    /// Whether this workload is a scheduled job rather than a service.
    pub fn is_job(&self) -> bool {
        self.schedule.is_some()
    }

    /// All secrets this workload may read: explicit plus those referenced
    /// from `env`.
    pub fn granted_secrets(&self) -> impl Iterator<Item = &Name> {
        self.secrets
            .iter()
            .chain(self.env.values().filter_map(|v| match v {
                EnvValue::Secret { secret } => Some(secret),
                EnvValue::Literal(_) => None,
            }))
    }
}

/// An environment variable value: a literal string or a secret reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum EnvValue {
    Literal(String),
    Secret { secret: Name },
}

/// A persistent volume attached to a workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    pub volume: Name,
    pub path: String,
    #[serde(default)]
    pub read_only: bool,
}

/// A Unix socket in the guest, forwarded to
/// `$XDG_RUNTIME_DIR/ownlab/sockets/<project>/<workload>/<name>.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SocketSpec {
    pub name: Name,
    /// Absolute path of the socket in the guest.
    pub path: String,
}

/// I/O limits of each instance. Rates are per second.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Throughput across all of the instance's disks, e.g. `"50MiB"`.
    #[serde(
        default,
        with = "crate::size::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<crate::size::Size>")]
    pub disk_bandwidth: Option<ByteSize>,
    /// I/O operations across all of the instance's disks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_iops: Option<u64>,
    /// Throughput of each network interface, in each direction.
    #[serde(
        default,
        with = "crate::size::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<crate::size::Size>")]
    pub network_bandwidth: Option<ByteSize>,
}

impl Limits {
    pub fn is_unlimited(&self) -> bool {
        *self == Self::default()
    }
}

/// Ephemeral per-instance disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScratchSpec {
    #[serde(with = "crate::size")]
    #[schemars(with = "crate::size::Size")]
    pub size: ByteSize,
}

/// Permission for this workload to use a bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BucketGrant {
    pub bucket: Name,
    pub access: Access,
}

// ---------------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------------

/// The database server a managed database runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseEngine {
    #[default]
    Postgres,
    /// Postgres with the `TimescaleDB` extension (hypertables, compression,
    /// continuous aggregates), preloaded and created in the initial
    /// database.
    Timescaledb,
}

impl DatabaseEngine {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The image it runs unless the database names another.
    pub fn default_image(self) -> &'static str {
        match self {
            Self::Postgres => "cgr.dev/chainguard/postgres:latest",
            // Timescale's own image, built like the official postgres one.
            // TimescaleDB lags Postgres releases: pg18 is its newest.
            Self::Timescaledb => "docker.io/timescale/timescaledb:latest-pg18",
        }
    }

    /// The port it listens on.
    pub fn port(self) -> u16 {
        5432
    }

    /// Libraries the server must preload (`shared_preload_libraries`).
    pub fn preload(self) -> &'static [&'static str] {
        match self {
            Self::Postgres => &[],
            Self::Timescaledb => &["timescaledb"],
        }
    }

    /// The extension the engine adds to Postgres, if any.
    pub fn extension(self) -> Option<&'static str> {
        match self {
            Self::Postgres => None,
            Self::Timescaledb => Some("timescaledb"),
        }
    }
}

impl fmt::Display for DatabaseEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Postgres => "postgres",
            Self::Timescaledb => "timescaledb",
        })
    }
}

impl std::str::FromStr for DatabaseEngine {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "postgres" | "postgresql" => Ok(Self::Postgres),
            "timescaledb" | "timescale" => Ok(Self::Timescaledb),
            _ => Err(format!("unknown engine `{s}` (postgres, timescaledb)")),
        }
    }
}

/// A server setting (`postgresql.conf` parameter): TOML strings, integers,
/// and booleans are accepted as they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum SettingValue {
    Bool(bool),
    Int(i64),
    Str(String),
}

impl fmt::Display for SettingValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(b) => write!(f, "{}", if *b { "on" } else { "off" }),
            Self::Int(i) => write!(f, "{i}"),
            Self::Str(s) => f.write_str(s),
        }
    }
}

/// Scheduled backups of a database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BackupPolicy {
    /// Cron expression, e.g. `"0 3 * * *"`.
    pub schedule: String,
    /// IANA time zone for `schedule`. Defaults to the host's zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Scheduled backups to keep (older ones are deleted). Backups taken by
    /// hand are kept until they are deleted.
    #[serde(default = "default_keep")]
    pub keep: u32,
}

fn default_keep() -> u32 {
    7
}

/// A managed database: a database server in a microVM, with its data on a
/// volume, credentials in secrets, stats, and backups. Workloads of the
/// project that the policy lets reach it can connect to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DatabaseSpec {
    pub name: Name,
    #[serde(default, skip_serializing_if = "DatabaseEngine::is_default")]
    pub engine: DatabaseEngine,
    /// Image to run instead of the engine's default
    /// ([`DatabaseEngine::default_image`]). It must behave like the
    /// official image (its entrypoint and `POSTGRES_*` variables).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,

    #[serde(default = "default_cpus")]
    pub cpus: u32,
    #[serde(with = "crate::size", default = "default_db_memory")]
    #[schemars(with = "crate::size::Size")]
    pub memory: ByteSize,
    /// Size of the data volume. It can grow, not shrink.
    #[serde(with = "crate::size", default = "default_db_storage")]
    #[schemars(with = "crate::size::Size")]
    pub storage: ByteSize,
    /// The drive its data is stored on, on a host that runs ownlab OS; the
    /// host's own disk by default. Fixed when the database is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive: Option<Name>,

    /// The superuser (`POSTGRES_USER`). Fixed when the database is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The database created at first start (`POSTGRES_DB`), by default named
    /// like the resource with `-` turned into `_`. Fixed when the database is
    /// created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,

    /// Server settings, passed as `-c name=value`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub config: BTreeMap<String, SettingValue>,
    /// Extra environment variables of the server.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, EnvValue>,
    /// Load `pg_stat_statements` so the console can show the slowest and
    /// most frequent queries.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub query_stats: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupPolicy>,
}

fn default_db_memory() -> ByteSize {
    ByteSize::gib(1)
}

fn default_db_storage() -> ByteSize {
    ByteSize::gib(10)
}

fn yes() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if
fn is_true(b: &bool) -> bool {
    *b
}

/// Environment variables a database's settings own.
pub const DATABASE_RESERVED_ENV: &[&str] = &[
    "POSTGRES_PASSWORD",
    "POSTGRES_PASSWORD_FILE",
    "POSTGRES_USER",
    "POSTGRES_USER_FILE",
    "POSTGRES_DB",
    "POSTGRES_DB_FILE",
    "PGDATA",
];

/// Where a database's volume is mounted, and its data directory in it (a
/// subdirectory: initdb wants an empty directory, and ext4's root has
/// `lost+found`).
pub const DATABASE_MOUNT: &str = "/var/lib/postgresql/data";
pub const DATABASE_PGDATA: &str = "/var/lib/postgresql/data/pgdata";

impl DatabaseSpec {
    pub fn image(&self) -> &str {
        self.image
            .as_deref()
            .unwrap_or_else(|| self.engine.default_image())
    }

    pub fn user(&self) -> &str {
        self.user.as_deref().unwrap_or("postgres")
    }

    /// The database created at first start.
    pub fn database(&self) -> String {
        self.database
            .clone()
            .unwrap_or_else(|| self.name.as_str().replace('-', "_"))
    }

    /// The secret holding the superuser's password.
    pub fn password_secret(&self) -> Option<Name> {
        format!("{}-password", self.name).parse().ok()
    }

    /// The secret holding a connection URL
    /// (`postgres://user:password@host:5432/database`).
    pub fn url_secret(&self) -> Option<Name> {
        format!("{}-url", self.name).parse().ok()
    }

    /// The secrets the database owns.
    pub fn secrets(&self) -> impl Iterator<Item = Name> {
        self.password_secret().into_iter().chain(self.url_secret())
    }

    /// Equal apart from what only matters to the daemon (backups) and what
    /// can change under a running server (storage), so it keeps running.
    pub fn same_runtime(&self, other: &Self) -> bool {
        let strip = |s: &Self| Self {
            backup: None,
            storage: default_db_storage(),
            ..s.clone()
        };
        strip(self) == strip(other)
    }
}

/// Whether `s` is a plain SQL identifier ownlab is happy to put in
/// statements and URLs unquoted: lowercase letters, digits, and `_`,
/// starting with a letter or `_`, at most 63 bytes.
pub fn is_sql_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && s.len() <= 63
}

/// Whether `s` is a server setting name, e.g. `shared_buffers` or
/// `auto_explain.log_min_duration`.
pub fn is_setting_name(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('.') && !s.ends_with('.') && s.split('.').all(is_sql_identifier)
}

// ---------------------------------------------------------------------------
// Duration
// ---------------------------------------------------------------------------

/// A human-friendly duration such as `"90s"`, `"30m"`, `"1h30m"`, or `"2d"`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(try_from = "String", into = "String")]
pub struct Duration(std::time::Duration);

impl Duration {
    pub fn as_std(self) -> std::time::Duration {
        self.0
    }
}

impl FromStr for Duration {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || format!("`{s}` is not a duration (examples: 90s, 30m, 1h30m, 2d)");
        if s.is_empty() {
            return Err(err());
        }
        let mut total: u64 = 0;
        let mut digits = String::new();
        for c in s.chars() {
            if c.is_ascii_digit() {
                digits.push(c);
                continue;
            }
            let unit = match c {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                _ => return Err(err()),
            };
            let n: u64 = digits.parse().map_err(|_| err())?;
            total = n
                .checked_mul(unit)
                .and_then(|v| total.checked_add(v))
                .ok_or_else(err)?;
            digits.clear();
        }
        if !digits.is_empty() {
            return Err(err());
        }
        Ok(Self(std::time::Duration::from_secs(total)))
    }
}

impl TryFrom<String> for Duration {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Duration> for String {
    fn from(d: Duration) -> Self {
        d.to_string()
    }
}

impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut secs = self.0.as_secs();
        if secs == 0 {
            return f.write_str("0s");
        }
        for (unit, len) in [("d", 86_400), ("h", 3600), ("m", 60), ("s", 1)] {
            if secs >= len {
                write!(f, "{}{unit}", secs / len)?;
                secs %= len;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!("90s".parse::<Duration>().unwrap().as_std().as_secs(), 90);
        assert_eq!(
            "1h30m".parse::<Duration>().unwrap().as_std().as_secs(),
            5400
        );
        assert_eq!("1h30m".parse::<Duration>().unwrap().to_string(), "1h30m");
        assert_eq!("90m".parse::<Duration>().unwrap().to_string(), "1h30m");
        for bad in ["", "10", "m", "5x", "1.5h"] {
            assert!(bad.parse::<Duration>().is_err(), "{bad}");
        }
    }

    /// The model is `proofs/Ownlab/Edges.lean`.
    #[test]
    fn durations_are_written_as_the_model_says() {
        let vectors = include_str!("../testdata/durations.txt");
        for line in vectors.lines().skip(2) {
            let (secs, text) = line.split_once(' ').unwrap();
            let d: Duration = text.parse().unwrap();
            assert_eq!(d.as_std().as_secs().to_string(), secs);
            assert_eq!(d.to_string(), text);
        }
    }

    /// The model is `proofs/Ownlab/Edges.lean`. A new field has to be in it,
    /// too.
    #[test]
    fn instances_are_replaced_as_the_model_says() {
        use serde_json::json;
        // A minimal spec, and another value of each field.
        let workload = json!({
            "name": "a", "kind": "container", "image": "x",
        });
        let workload_other = json!({
            "name": "b", "kind": "vm", "image": "y", "entrypoint": ["a"], "command": ["a"],
            "cpus": 7, "memory": "3GiB", "replicas": 3, "restart": "never", "env": { "A": "b" },
            "secrets": ["s"], "ports": [{ "host": 1, "guest": 2 }],
            "service": { "name": "s", "endpoints": ["tcp:80"] },
            "mounts": [{ "volume": "v", "path": "/v" }], "scratch": { "size": "1GiB" },
            "limits": { "disk_iops": 5 }, "nested_containers": true,
            "sockets": [{ "name": "s", "path": "/s" }], "schedule": "@daily",
            "timezone": "UTC", "concurrency": "replace", "timeout": "5m", "history": 5,
            "idle": "10m",
            "disk": "9GiB", "ssh_keys": ["k"], "user_data": "u",
        });
        let database = json!({ "name": "a", "engine": "postgres" });
        let database_other = json!({
            "name": "b", "engine": "timescaledb", "image": "y", "cpus": 7, "memory": "3GiB",
            "storage": "99GiB", "drive": "d", "user": "u", "database": "d",
            "config": { "a": "b" }, "env": { "A": "b" }, "query_stats": false,
            "backup": { "schedule": "@daily" },
        });
        let fields = |schema: schemars::Schema| -> std::collections::BTreeSet<String> {
            let schema = schema.to_value();
            schema["properties"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect()
        };
        let mut left = [
            fields(schemars::schema_for!(WorkloadSpec)),
            fields(schemars::schema_for!(DatabaseSpec)),
        ];
        // What the daemon derives from the policy isn't in the schema.
        left[0].extend(["networks", "flows", "egress", "buckets"].map(str::to_owned));
        for line in include_str!("../testdata/runtime.txt").lines().skip(2) {
            let w: Vec<&str> = line.split(' ').collect();
            let changed = |spec: &serde_json::Value, other: &serde_json::Value| {
                let mut new = spec.clone();
                new[w[1]] = other[w[1]].clone();
                new
            };
            let same = if w[0] == "workload" {
                assert!(left[0].remove(w[1]), "{line}");
                let old: WorkloadSpec = serde_json::from_value(workload.clone()).unwrap();
                let mut new = old.clone();
                match w[1] {
                    "networks" => new.networks = vec!["n".parse().unwrap()],
                    "flows" => {
                        new.flows = vec![Flow {
                            to: "b".parse().unwrap(),
                            port: None,
                        }];
                    }
                    "egress" => new.egress = vec!["a.example:443".parse().unwrap()],
                    "buckets" => {
                        new.buckets = vec![BucketGrant {
                            bucket: "b".parse().unwrap(),
                            access: Access::Read,
                        }];
                    }
                    _ => {
                        let changed = changed(&workload, &workload_other);
                        new = serde_json::from_value(changed).expect(line);
                    }
                }
                assert_ne!(old, new, "{line}");
                old.same_runtime(&new)
            } else {
                assert!(left[1].remove(w[1]), "{line}");
                let old: DatabaseSpec = serde_json::from_value(database.clone()).unwrap();
                let new = changed(&database, &database_other);
                let new: DatabaseSpec = serde_json::from_value(new).expect(line);
                assert_ne!(old, new, "{line}");
                old.same_runtime(&new)
            };
            assert_eq!(same, w[2] == "same", "{line}");
        }
        assert!(
            left.iter().all(std::collections::BTreeSet::is_empty),
            "{left:?}"
        );
    }
}
