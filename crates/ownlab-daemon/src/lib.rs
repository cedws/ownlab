//! The ownlab control plane.
//!
//! `ownlab daemon` runs as two processes:
//!
//! - The **supervisor** stays in the host namespaces. It starts the inner
//!   daemon, opens host sockets for its egress relay (the namespace's only
//!   way out, see [`ownlab_net::uplink`]), and listens on published host
//!   ports, handing each connection to the inner daemon over a unix socket
//!   ([`supervisor`]).
//! - The **inner daemon** runs in a private user + network + mount
//!   namespace where it is "root" without any host privileges. It owns the
//!   TAP devices, nftables rules, cloud-hypervisor processes, and serves the
//!   API, metadata, S3, and DNS ([`inner`]).
//!
//! Inside the inner daemon:
//!
//! - [`api`]: REST/JSON over the unix socket. Imperative calls and
//!   [`apply`] both write desired state to the [`store`].
//! - [`reconcile`]: converges running instances toward desired state;
//!   [`instance`] runs one instance from boot to cleanup.
//! - [`network`]: computes firewall rules and published ports.
//! - [`sleep`]: stops workloads that nobody uses, until somebody does.
//! - [`sched`]: cron triggers and job run history.
//! - [`services`]: metadata, DNS, and S3 backends.

mod api;
mod apply;
mod cloudinit;
mod daemon;
mod databases;
#[cfg(feature = "os")]
mod drives;
#[cfg(not(feature = "os"))]
#[path = "drives_none.rs"]
mod drives;
mod events;
mod grow;
mod housekeeping;
mod inner;
mod instance;
mod limited;
mod logfile;
mod mcp;
mod names;
mod network;
mod paths;
mod policy;
mod quota;
mod reconcile;
mod recovery;
mod registry;
mod sched;
mod services;
mod sleep;
mod snapshots;
mod stats;
mod store;
mod supervisor;
mod syslog;
mod tailscale;
mod telemetry;
mod trash;
mod web;

use anyhow::Result;

pub use paths::Config;
pub use syslog::SystemLog;

/// Set in the environment of the inner daemon process.
const INNER_ENV: &str = "OWNLAB_DAEMON_INNER";

/// The inner daemon's exit status when it wants to be started again.
const RESTART_EXIT: i32 = 75;

/// Run the daemon until shutdown.
pub fn run(config: &Config) -> Result<()> {
    if std::env::var_os(INNER_ENV).is_some() {
        if inner::run(config).inspect_err(why_it_stops)? {
            std::process::exit(RESTART_EXIT);
        }
        Ok(())
    } else {
        supervisor::run(config).inspect_err(why_it_stops)
    }
}

/// An error that ends the daemon goes to stderr, and to its log.
fn why_it_stops(e: &anyhow::Error) {
    syslog::error(format!("{e:#}"));
}
