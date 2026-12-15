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
use serde::{Deserialize, Serialize};

use crate::name::Name;
use crate::net::{EgressRule, PortMapping, PortSpec, ServiceEndpoint};

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

/// An isolated L2 network: one bridge inside ownlab's network namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSpec {
    pub name: Name,
    /// Subnet for IPAM. If omitted, ownlab allocates one from its pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<IpNet>,
    #[serde(default)]
    pub policy: NetworkPolicy,
}

/// East-west traffic policy within a network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkPolicy {
    /// Members cannot talk to each other except through explicit `allow`
    /// rules. This is the default.
    #[default]
    Isolated,
    /// Members can reach each other on any port.
    Open,
}

// ---------------------------------------------------------------------------
// Volume, bucket, secret
// ---------------------------------------------------------------------------

/// A persistent block volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeSpec {
    pub name: Name,
    pub size: ByteSize,
}

/// An S3 bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketSpec {
    pub name: Name,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<ByteSize>,
}

/// A secret. Manifests never contain secret values: they name a source
/// that `ownlab apply` reads on the client side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    Never,
    #[default]
    OnFailure,
    Always,
}

/// What a scheduled job does if its previous run is still going.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConcurrencyPolicy {
    Allow,
    #[default]
    Forbid,
    Replace,
}

/// Access level of a bucket grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    Read,
    Write,
    ReadWrite,
}

/// A Tailscale Service (`svc:<name>`) a workload is served as: tailscaled
/// answers on the Service's tailnet address and proxies to the workload's
/// instances. The Service must be defined in the tailnet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default = "default_memory")]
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
    pub networks: Vec<Name>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortMapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<AllowRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<EgressRule>,
    /// Ports reachable from the tailnet, when the daemon is connected to
    /// Tailscale. Empty means the workload isn't exposed there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tailnet: Vec<PortSpec>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub buckets: Vec<BucketGrant>,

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

    // --- VM only (except user_data) ---
    /// Root disk size (VMs only). The base image is grown to this size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    /// instances without replacing them, and the replica count and
    /// job history, which only change how many instances or runs are kept.
    pub fn same_runtime(&self, other: &Self) -> bool {
        let strip = |s: &Self| Self {
            allow: Vec::new(),
            egress: Vec::new(),
            tailnet: Vec::new(),
            service: None,
            buckets: Vec::new(),
            replicas: 0,
            history: None,
            ..s.clone()
        };
        strip(self) == strip(other)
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EnvValue {
    Literal(String),
    Secret { secret: Name },
}

/// Permission for this workload to open connections to another workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowRule {
    /// Target workload. It must share at least one network with this one.
    pub to: Name,
    pub port: PortSpec,
}

/// A persistent volume attached to a workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    pub volume: Name,
    pub path: String,
    #[serde(default)]
    pub read_only: bool,
}

/// A Unix socket in the guest, forwarded to
/// `$XDG_RUNTIME_DIR/ownlab/sockets/<project>/<workload>/<name>.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketSpec {
    pub name: Name,
    /// Absolute path of the socket in the guest.
    pub path: String,
}

/// I/O limits of each instance. Rates are per second.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Throughput across all of the instance's disks, e.g. `"50MiB"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_bandwidth: Option<ByteSize>,
    /// I/O operations across all of the instance's disks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_iops: Option<u64>,
    /// Throughput of each network interface, in each direction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_bandwidth: Option<ByteSize>,
}

impl Limits {
    pub fn is_unlimited(&self) -> bool {
        *self == Self::default()
    }
}

/// Ephemeral per-instance disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScratchSpec {
    pub size: ByteSize,
}

/// Permission for this workload to use a bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketGrant {
    pub bucket: Name,
    pub access: Access,
}

// ---------------------------------------------------------------------------
// Duration
// ---------------------------------------------------------------------------

/// A human-friendly duration such as `"90s"`, `"30m"`, `"1h30m"`, or `"2d"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
}
