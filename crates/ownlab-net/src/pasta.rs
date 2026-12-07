//! Connecting the namespace to the host with pasta (from passt).

use std::path::Path;

use anyhow::{Context, Result};
use tokio::process::{Child, Command};

use crate::{UPLINK, UPSTREAM_DNS_IP};

/// Attach pasta to the namespaces of `pid`. Must be called from the *host*
/// namespaces. Port forwarding is disabled (ownlab proxies published ports
/// itself), the host gateway is not mapped to host loopback, and DNS sent
/// to [`UPSTREAM_DNS_IP`] is forwarded to the host's resolver.
pub fn spawn(pasta: &Path, pid: u32) -> Result<Child> {
    let dns = UPSTREAM_DNS_IP.to_string();
    Command::new(pasta)
        .args([
            "--config-net",
            "--quiet",
            "--foreground",
            "-4",
            "--ns-ifname",
            UPLINK,
            "--no-map-gw",
            "--dns-forward",
            &dns,
            "-t",
            "none",
            "-u",
            "none",
            "-T",
            "none",
            "-U",
            "none",
        ])
        .arg(pid.to_string())
        .kill_on_drop(true)
        .spawn()
        .context("starting pasta")
}
