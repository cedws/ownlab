//! The contract between the daemon and the guest init.
//!
//! The daemon writes a [`GuestConfig`] onto a small raw block device (serial
//! [`CONFIG_DISK_SERIAL`]): an 8-byte little-endian length followed by JSON.
//! Once booted, the guest agent listens on vsock port [`AGENT_PORT`] for
//! [`AgentRequest`]s.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

pub const ROOT_DISK_SERIAL: &str = "ownlab-root";
pub const SCRATCH_DISK_SERIAL: &str = "ownlab-scratch";
pub const CONFIG_DISK_SERIAL: &str = "ownlab-config";
/// vsock port the guest agent listens on.
pub const AGENT_PORT: u32 = 1024;
/// Line the init prints on the serial console when the workload exits.
pub const EXIT_MARKER: &str = "OWNLAB_EXIT_CODE=";
/// Exit code the guest init reports when it fails itself (rather than the
/// workload), after logging `fatal: <reason>` on the serial console.
pub const INIT_FAILED: i32 = 125;

/// Everything the guest init needs to start a container.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestConfig {
    pub project: String,
    pub workload: String,
    pub instance: String,
    pub hostname: String,
    /// Fully resolved argv (entrypoint + cmd, after overrides).
    pub argv: Vec<String>,
    /// `KEY=value` pairs (image env, then workload env, then `OWNLAB_*`).
    pub env: Vec<String>,
    pub workdir: String,
    /// `uid[:gid]` or `name[:group]`, resolved inside the rootfs.
    pub user: String,
    pub interfaces: Vec<GuestInterface>,
    pub nameservers: Vec<Ipv4Addr>,
    pub search: Vec<String>,
    /// Extra `/etc/hosts` entries.
    pub hosts: Vec<(Ipv4Addr, String)>,
    pub mounts: Vec<GuestMount>,
    /// Grace period between SIGTERM and SIGKILL on stop.
    pub stop_timeout_secs: u64,
    /// Load the kernel modules nested container engines need.
    #[serde(default)]
    pub nested_containers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestInterface {
    pub mac: String,
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
    /// The instance's IPv6 address (a /128), routed through `fe80::1`.
    #[serde(default)]
    pub address6: Option<Ipv6Addr>,
    /// Install the default route through this interface.
    pub default_route: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestMount {
    /// virtio-blk serial of the volume disk.
    pub serial: String,
    pub path: String,
    pub read_only: bool,
}

/// First line (JSON) sent by the daemon on a new agent connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum AgentRequest {
    /// Run a process. The connection then carries [`frame`]s both ways.
    Exec {
        argv: Vec<String>,
        #[serde(default)]
        env: Vec<String>,
        #[serde(default)]
        tty: bool,
    },
    /// Gracefully stop the workload and power off.
    Stop,
    /// Connect to a Unix socket in the guest. The connection then carries
    /// the socket's bytes both ways.
    Forward { path: String },
}

/// Framing for exec streams: `[kind: u8][len: u32 BE][payload]`.
pub mod frame {
    pub const STDIN: u8 = 0;
    pub const STDOUT: u8 = 1;
    pub const STDERR: u8 = 2;
    /// Payload: exit code as i32 BE. Last frame from the guest.
    pub const EXIT: u8 = 3;
    pub const STDIN_EOF: u8 = 4;
    /// Payload: rows u16 BE, cols u16 BE.
    pub const RESIZE: u8 = 5;
    /// Payload: UTF-8 error message (e.g. command not found).
    pub const ERROR: u8 = 6;

    /// Encode one frame.
    pub fn encode(kind: u8, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(payload.len()).expect("frame payload under 4 GiB");
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(kind);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }
}
