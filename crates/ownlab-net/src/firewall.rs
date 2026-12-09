//! The nftables ruleset.
//!
//! The daemon computes a [`Policy`] from desired state and running
//! instances; [`Firewall::apply`] renders it and replaces ownlab's table in a
//! single `nft -f` transaction, so there is never a moment with partial
//! rules. DNS-learned egress addresses live in a timed set that is updated
//! incrementally ([`Firewall::learn_egress`]).

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use ipnet::Ipv4Net;
use tokio::io::AsyncWriteExt;

use crate::{METADATA_IP, NON_PUBLIC, S3_IP, TAILNET_IF, TAP_PREFIX, UPLINK};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// An instance's interface on one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub tap: String,
    pub ip: Ipv4Addr,
}

/// Everything the firewall needs to know.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub endpoints: Vec<Endpoint>,
    /// East-west: (src, dst, proto, port).
    pub allow: Vec<(Ipv4Addr, Ipv4Addr, Proto, u16)>,
    /// Networks with `policy = "open"`.
    pub open_networks: Vec<Ipv4Net>,
    /// Egress to address ranges: (src, dst range, proto, port). Callers
    /// pass ranges through [`crate::public_part`].
    pub egress: Vec<(Ipv4Addr, Ipv4Net, Proto, u16)>,
    /// Egress to any public destination (never [`NON_PUBLIC`] ranges):
    /// (src, proto, port).
    pub egress_any: Vec<(Ipv4Addr, Proto, u16)>,
    /// Instances allowed to reach the S3 endpoint.
    pub s3_clients: Vec<Ipv4Addr>,
    /// Reachable from the tailnet: (instance address, proto, port).
    pub tailnet: Vec<(Ipv4Addr, Proto, u16)>,
}

fn elements(items: impl IntoIterator<Item = String>) -> String {
    let v: Vec<String> = items.into_iter().collect();
    if v.is_empty() {
        String::new()
    } else {
        format!(" elements = {{ {} }};", v.join(", "))
    }
}

impl Policy {
    /// The complete nft script (destroys and recreates `table inet ownlab`).
    pub fn render(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "destroy table inet ownlab");
        let _ = writeln!(s, "table inet ownlab {{");

        let _ = writeln!(
            s,
            "  set endpoints {{ type ifname . ipv4_addr;{} }}",
            elements(
                self.endpoints
                    .iter()
                    .map(|e| format!("\"{}\" . {}", e.tap, e.ip))
            )
        );
        let _ = writeln!(
            s,
            "  set allow4 {{ type ipv4_addr . ipv4_addr . inet_proto . inet_service;{} }}",
            elements(
                self.allow
                    .iter()
                    .map(|(a, b, p, port)| format!("{a} . {b} . {} . {port}", p.as_str()))
            )
        );
        let _ = writeln!(
            s,
            "  set egress4 {{ type ipv4_addr . ipv4_addr . inet_proto . inet_service; flags interval;{} }}",
            elements(
                self.egress
                    .iter()
                    .map(|(a, n, p, port)| format!("{a} . {n} . {} . {port}", p.as_str()))
            )
        );
        let _ = writeln!(
            s,
            "  set egress_dns4 {{ type ipv4_addr . ipv4_addr . inet_proto . inet_service; flags timeout; }}"
        );
        let _ = writeln!(
            s,
            "  set egress_any4 {{ type ipv4_addr . inet_proto . inet_service;{} }}",
            elements(
                self.egress_any
                    .iter()
                    .map(|(a, p, port)| format!("{a} . {} . {port}", p.as_str()))
            )
        );
        let _ = writeln!(
            s,
            "  set s3_clients {{ type ipv4_addr;{} }}",
            elements(self.s3_clients.iter().map(ToString::to_string))
        );

        let _ = writeln!(
            s,
            "  set tailnet4 {{ type ipv4_addr . inet_proto . inet_service;{} }}",
            elements(
                self.tailnet
                    .iter()
                    .map(|(a, p, port)| format!("{a} . {} . {port}", p.as_str()))
            )
        );

        let taps = format!("\"{TAP_PREFIX}*\"");
        let ts = format!("\"{TAILNET_IF}\"");

        // Anti-spoofing, before anything else (and before conntrack).
        let _ = writeln!(s, "  chain prerouting {{");
        let _ = writeln!(
            s,
            "    type filter hook prerouting priority raw; policy accept;"
        );
        let _ = writeln!(s, "    iifname {taps} meta nfproto ipv6 drop");
        let _ = writeln!(
            s,
            "    iifname {taps} meta protocol ip iifname . ip saddr != @endpoints drop"
        );
        let _ = writeln!(s, "  }}");

        // Traffic to the daemon itself.
        let _ = writeln!(s, "  chain input {{");
        let _ = writeln!(
            s,
            "    type filter hook input priority filter; policy accept;"
        );
        // From the tailnet: DNS only.
        let _ = writeln!(s, "    iifname {ts} ct state established,related accept");
        let _ = writeln!(
            s,
            "    iifname {ts} meta l4proto {{ tcp, udp }} th dport 53 accept"
        );
        let _ = writeln!(s, "    iifname {ts} icmp type echo-request accept");
        let _ = writeln!(s, "    iifname {ts} counter drop");
        let _ = writeln!(s, "    iifname != {taps} accept");
        let _ = writeln!(s, "    ct state established,related accept");
        let _ = writeln!(s, "    ip daddr {METADATA_IP} tcp dport 80 accept");
        let _ = writeln!(
            s,
            "    ip daddr {S3_IP} tcp dport 80 ip saddr @s3_clients accept"
        );
        let _ = writeln!(
            s,
            "    ip daddr != {{ {METADATA_IP}, {S3_IP} }} meta l4proto {{ tcp, udp }} th dport 53 accept"
        );
        let _ = writeln!(s, "    icmp type echo-request accept");
        let _ = writeln!(s, "    counter drop");
        let _ = writeln!(s, "  }}");

        // Routed traffic: east-west and egress. Egress leaves through the
        // uplink to the relay (see `crate::egress`), with source addresses
        // intact: the relay attributes flows by them.
        let _ = writeln!(s, "  chain forward {{");
        let _ = writeln!(
            s,
            "    type filter hook forward priority filter; policy drop;"
        );
        let _ = writeln!(s, "    ct state established,related accept");
        let _ = writeln!(s, "    ct state invalid drop");
        let _ = writeln!(
            s,
            "    iifname {taps} oifname {taps} ip saddr . ip daddr . meta l4proto . th dport @allow4 accept"
        );
        for net in &self.open_networks {
            let _ = writeln!(
                s,
                "    iifname {taps} oifname {taps} ip saddr {net} ip daddr {net} accept"
            );
        }
        let _ = writeln!(
            s,
            "    iifname {ts} oifname {taps} ip daddr . meta l4proto . th dport @tailnet4 accept"
        );
        let _ = writeln!(
            s,
            "    iifname {taps} oifname \"{UPLINK}\" ip saddr . ip daddr . meta l4proto . th dport @egress4 accept"
        );
        let _ = writeln!(
            s,
            "    iifname {taps} oifname \"{UPLINK}\" ip saddr . ip daddr . meta l4proto . th dport @egress_dns4 accept"
        );
        let non_public = NON_PUBLIC
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            s,
            "    iifname {taps} oifname \"{UPLINK}\" ip daddr != {{ {non_public} }} ip saddr . meta l4proto . th dport @egress_any4 accept"
        );
        // Refuse what instances may not send rather than dropping it, so
        // clients fail at once ("connection refused") instead of timing out.
        let _ = writeln!(
            s,
            "    iifname {taps} meta l4proto tcp counter reject with tcp reset"
        );
        let _ = writeln!(
            s,
            "    iifname {taps} counter reject with icmpx admin-prohibited"
        );
        let _ = writeln!(s, "    counter drop");
        let _ = writeln!(s, "  }}");

        let _ = writeln!(s, "}}");
        s
    }
}

/// The addresses of a DNS answer an egress hostname rule may reach. A
/// hostname rule means a public host: a name whose records point into the
/// host's LAN, tailnet, or other non-public space (DNS rebinding, or a
/// domain someone else controls under a wildcard) must not open a path
/// there. Only a CIDR rule names such a range.
fn public_addresses(addrs: &[(Ipv4Addr, u32)]) -> Vec<(Ipv4Addr, u32)> {
    addrs
        .iter()
        .filter(|(ip, _)| !crate::NON_PUBLIC.iter().any(|n| n.contains(ip)))
        .copied()
        .collect()
}

/// Applies policies with `nft`.
#[derive(Debug, Clone)]
pub struct Firewall {
    nft: PathBuf,
}

impl Firewall {
    pub fn new(nft: impl Into<PathBuf>) -> Self {
        Self { nft: nft.into() }
    }

    async fn script(&self, script: &str) -> Result<()> {
        let mut child = tokio::process::Command::new(&self.nft)
            .args(["-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .context("running nft")?;
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(script.as_bytes())
            .await?;
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            anyhow::bail!(
                "nft failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    /// Atomically replace the ruleset. DNS-learned egress entries are
    /// dropped and relearned on the next lookup.
    pub async fn apply(&self, policy: &Policy) -> Result<()> {
        self.script(&policy.render()).await
    }

    /// Allow `src` to reach `addrs` on `ports` for `ttl` seconds (from DNS).
    pub async fn learn_egress(
        &self,
        src: Ipv4Addr,
        addrs: &[(Ipv4Addr, u32)],
        ports: &[(Proto, u16)],
    ) -> Result<()> {
        let public = public_addresses(addrs);
        if public.is_empty() || ports.is_empty() {
            return Ok(());
        }
        let elems: Vec<String> = public
            .iter()
            .flat_map(|(ip, ttl)| {
                // Keep entries a little longer than the record's TTL so
                // connections opened right before expiry still work.
                let ttl = (*ttl).clamp(60, 86_400) + 30;
                ports.iter().map(move |(p, port)| {
                    format!("{src} . {ip} . {} . {port} timeout {ttl}s", p.as_str())
                })
            })
            .collect();
        self.script(&format!(
            "add element inet ownlab egress_dns4 {{ {} }}\n",
            elems.join(", ")
        ))
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn renders_default_deny_with_rules() {
        let p = Policy {
            endpoints: vec![Endpoint {
                tap: "tiabc".into(),
                ip: ip("10.80.0.2"),
            }],
            allow: vec![(ip("10.80.0.2"), ip("10.80.0.3"), Proto::Tcp, 5432)],
            egress: vec![(
                ip("10.80.0.2"),
                "1.2.3.0/24".parse().unwrap(),
                Proto::Tcp,
                443,
            )],
            s3_clients: vec![ip("10.80.0.2")],
            tailnet: vec![(ip("10.80.0.2"), Proto::Tcp, 80)],
            ..Policy::default()
        };
        let r = p.render();
        assert!(r.starts_with("destroy table inet ownlab\n"));
        assert!(r.contains("\"tiabc\" . 10.80.0.2"));
        assert!(r.contains("10.80.0.2 . 10.80.0.3 . tcp . 5432"));
        assert!(r.contains("10.80.0.2 . 1.2.3.0/24 . tcp . 443"));
        assert!(r.contains("type filter hook forward priority filter; policy drop;"));
        assert!(r.contains("iifname \"ti*\" oifname \"ownlab0\" ip saddr . ip daddr . meta l4proto . th dport @egress4 accept"));
        assert!(!r.contains("masquerade"));
        // "Anywhere" never includes the host's LAN or tailnet.
        assert!(r.contains("ip daddr != { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10,"));
        assert!(r.contains("192.168.0.0/16"));
        // Denied instance traffic is refused, after every accept rule.
        let fwd = &r[r.find("chain forward").unwrap()..];
        assert!(fwd.find("reject with tcp reset").unwrap() > fwd.find("@egress_any4").unwrap());
        assert!(r.contains("set tailnet4 { type ipv4_addr . inet_proto . inet_service; elements = { 10.80.0.2 . tcp . 80 }; }"));
        assert!(r.contains("iifname \"tailscale0\" oifname \"ti*\" ip daddr . meta l4proto . th dport @tailnet4 accept"));
        // The tailnet only reaches the daemon's DNS server.
        let input = &r[r.find("chain input").unwrap()..r.find("chain forward").unwrap()];
        let ts_drop = input.find("iifname \"tailscale0\" counter drop").unwrap();
        assert!(ts_drop < input.find("iifname != \"ti*\" accept").unwrap());
    }

    #[test]
    fn hostname_rules_never_learn_non_public_addresses() {
        let answer = [
            (ip("93.184.216.34"), 300),
            (ip("10.1.2.3"), 300),
            (ip("192.168.1.10"), 300),
            (ip("100.100.1.1"), 300),
            (ip("169.254.169.254"), 300),
            (ip("127.0.0.1"), 300),
            (ip("8.8.8.8"), 60),
        ];
        assert_eq!(
            public_addresses(&answer),
            [(ip("93.184.216.34"), 300), (ip("8.8.8.8"), 60)]
        );
    }

    #[test]
    fn tailnet_addresses() {
        assert!(crate::is_tailnet(ip("100.64.0.1")));
        assert!(crate::is_tailnet(ip("100.127.255.254")));
        assert!(!crate::is_tailnet(ip("100.128.0.1")));
        assert!(!crate::is_tailnet(ip("10.80.0.2")));
    }

    #[test]
    fn empty_policy_has_no_elements_or_nat() {
        let r = Policy::default().render();
        assert!(!r.contains("elements"));
        assert!(!r.contains("masquerade"));
    }
}
