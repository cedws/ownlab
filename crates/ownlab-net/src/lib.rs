//! Rootless, deny-by-default networking.
//!
//! **Namespace** ([`ns`]): at startup the daemon unshares a user, network,
//! and mount namespace, mapping the invoking user to root. Inside it the
//! daemon has `CAP_NET_ADMIN` over *its own* network stack only; the host is
//! never modified.
//!
//! **Uplink** ([`uplink`], [`egress`]): the namespace has no device
//! connected to the host. Its default route leads to the egress relay, in a
//! network namespace of its own, which terminates every flow (`TPROXY`) and
//! has the supervisor, still in the host's namespaces, open the matching
//! TCP or UDP socket on the host. This carries the daemon's own traffic
//! (registry pulls, DNS) and allowed instance egress.
//!
//! **Routed TAPs** ([`links`]): there are no bridges. Each instance gets one
//! TAP per network with a host route to its address, and the network's
//! gateway address on the TAP (proxy ARP answers for the rest of the
//! subnet). All traffic between instances is therefore *routed* through the
//! namespace and passes the nftables `forward` chain, where policy applies.
//!
//! **Policy** ([`firewall`]): one nftables table owned by ownlab, replaced
//! atomically on every change:
//! - anti-spoofing: packets from a TAP must carry that TAP's address, so the
//!   source address reliably identifies the instance (used by the metadata
//!   service, DNS, and S3);
//! - east-west traffic is dropped unless an `allow` rule or an open network
//!   permits it;
//! - egress to the uplink is dropped unless an egress rule matches; hostname
//!   rules are resolved by [`dns`], which adds the answers to a timed set;
//! - the metadata service, DNS, and (for grant holders) S3 are reachable.
//!
//! **DNS** ([`dns`]): answers `*.ownlab.internal` from daemon state and
//! forwards other queries upstream only for instances with egress rules, so
//! a workload without egress can't even use DNS to exfiltrate data.

pub mod dns;
pub mod egress;
pub mod firewall;
pub mod ipam;
pub mod links;
pub mod ns;
pub mod uplink;

use std::net::Ipv4Addr;

/// Address of the metadata service inside the namespace.
pub const METADATA_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
/// Address of the S3 endpoint inside the namespace.
pub const S3_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 253);
/// Upstream DNS server of the namespace: the supervisor connects flows to
/// port 53 here to the host's resolver instead.
pub const UPSTREAM_DNS_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 53);
/// The namespace's end of the link to the egress relay, which holds its
/// default route.
pub const UPLINK: &str = "ownlab0";
/// The namespace's address on [`UPLINK`] (source of its own traffic).
pub const UPLINK_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 1);
/// The relay's address on the link: the namespace's default gateway.
pub const RELAY_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 2);
/// tailscaled's TUN device inside the namespace (when Tailscale is enabled).
pub const TAILNET_IF: &str = "tailscale0";
/// Tailscale's IPv4 address range (CGNAT space).
pub const TAILNET_V4: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 0);
pub const TAILNET_V4_PREFIX: u8 = 10;

/// Is `ip` a Tailscale node address?
pub fn is_tailnet(ip: Ipv4Addr) -> bool {
    u32::from(ip) >> (32 - TAILNET_V4_PREFIX) == u32::from(TAILNET_V4) >> (32 - TAILNET_V4_PREFIX)
}
/// Prefix of instance TAP device names.
pub const TAP_PREFIX: &str = "ti";

/// Run an external command, failing with its stderr.
pub(crate) async fn run(program: &std::path::Path, args: &[&str]) -> anyhow::Result<String> {
    let out = tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
        .map_err(|e| anyhow::anyhow!("running {}: {e}", program.display()))?;
    if !out.status.success() {
        anyhow::bail!(
            "{} {} failed: {}",
            program.display(),
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
