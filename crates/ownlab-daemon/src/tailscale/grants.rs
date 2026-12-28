//! Who may connect between the tailnet and workloads, by name.
//!
//! The tailnet policy says it, in an app capability of ownlab's. What devices
//! may reach is in a grant to this node; its `src` says which devices:
//!
//! ```json
//! { "src": ["group:dev"], "dst": ["tag:ownlab"], "app": {
//!   "github.com/cedws/ownlab": [
//!     { "dst": ["shop/web"], "ip": ["tcp:80"] }
//!   ] } }
//! ```
//!
//! What workloads may reach is an attribute of this node (`nodeAttrs`), as a
//! grant's capabilities are only told to its `dst`:
//!
//! ```json
//! { "target": ["tag:ownlab"], "app": {
//!   "github.com/cedws/ownlab": [
//!     { "src": ["shop/worker"], "dst": ["tag:nas"], "ip": ["tcp:445"] }
//!   ] } }
//! ```
//!
//! The firewall holds each new connection (see [`ownlab_net::tailnet`]) while
//! this looks up who is at either end. Everything uncertain is refused.

use std::net::{IpAddr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use ownlab_api::name::Name;
use ownlab_net::firewall::Proto;
use ownlab_net::tailnet::{Direction, Flow};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::Tailscale;
use crate::daemon::Daemon;

const CAPABILITY: &str = "github.com/cedws/ownlab";
/// Access that was taken away ends within this time.
const RECHECK: Duration = Duration::from_secs(30);

/// What the devices of a grant may reach. An entry with a field that isn't
/// known here, or a value that makes no sense, doesn't count at all: it may
/// have been meant to limit it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inbound {
    /// The nodes it is for, by their names on the tailnet; all if left out.
    hosts: Option<Vec<Pattern>>,
    dst: Vec<Workloads>,
    ip: Vec<Ports>,
}

/// What workloads may reach on the tailnet.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Outbound {
    hosts: Option<Vec<Pattern>>,
    src: Vec<Workloads>,
    dst: Vec<Devices>,
    ip: Vec<Ports>,
}

/// A name, or how it starts: `web`, `web-*`, or `*`.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
struct Pattern(String);

impl TryFrom<String> for Pattern {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        if s.is_empty() || s.strip_suffix('*').unwrap_or(&s).contains('*') {
            return Err(format!("`{s}` isn't a name, or the start of one and `*`"));
        }
        Ok(Self(s))
    }
}

impl Pattern {
    fn matches(&self, name: &str) -> bool {
        match self.0.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => self.0 == name,
        }
    }
}

/// `project/workload`, or `*` for all.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
struct Workloads {
    project: Pattern,
    workload: Pattern,
}

impl TryFrom<String> for Workloads {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        let (project, workload) = match s.split_once('/') {
            Some(parts) => parts,
            None if s == "*" => ("*", "*"),
            None => return Err(format!("`{s}` isn't `project/workload`")),
        };
        Ok(Self {
            project: Pattern::try_from(project.to_owned())?,
            workload: Pattern::try_from(workload.to_owned())?,
        })
    }
}

/// Devices on the tailnet: `tag:nas`, a machine name, or `*`.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
enum Devices {
    Tag(String),
    Named(Pattern),
}

impl TryFrom<String> for Devices {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        if s.starts_with("tag:") {
            return Ok(Self::Tag(s));
        }
        // Who is in a group is only known to the tailnet.
        if s.contains(':') || s.parse::<IpAddr>().is_ok() {
            return Err(format!("`{s}` isn't a tag or a machine's name"));
        }
        Pattern::try_from(s).map(Self::Named)
    }
}

impl Devices {
    fn has(&self, d: &Device) -> bool {
        match self {
            Self::Tag(t) => d.tags.contains(t),
            Self::Named(p) => p.matches(d.machine()) || p.matches(&d.dns_name),
        }
    }
}

/// Ports as in a grant's `ip`: `443` and `80-90` (any protocol), `tcp:443`,
/// `udp:60000-61000`, `tcp:*`, or `*`. Only TCP and UDP get through.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
struct Ports {
    /// Any if `None`.
    proto: Option<Proto>,
    ports: RangeInclusive<u16>,
}

impl TryFrom<String> for Ports {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        let (proto, ports) = match s.split_once(':') {
            Some(("tcp", ports)) => (Some(Proto::Tcp), ports),
            Some(("udp", ports)) => (Some(Proto::Udp), ports),
            Some(_) => return Err(format!("`{s}`: only `tcp` and `udp` reach workloads")),
            None => (None, s.as_str()),
        };
        let port = |p: &str| {
            p.parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("`{s}`: `{p}` isn't a port"))
        };
        let ports = match ports.split_once('-') {
            _ if ports == "*" => 1..=u16::MAX,
            Some((first, last)) => port(first)?..=port(last)?,
            None => port(ports)?..=port(ports)?,
        };
        if ports.is_empty() {
            return Err(format!("`{s}`: the range ends before it starts"));
        }
        Ok(Self { proto, ports })
    }
}

/// A project and one of its workloads.
type Workload = (Name, Name);

fn on_host(hosts: Option<&Vec<Pattern>>, host: &str) -> bool {
    hosts.is_none_or(|h| h.iter().any(|h| h.matches(host)))
}

fn has_workload(list: &[Workloads], (project, workload): &Workload) -> bool {
    list.iter()
        .any(|w| w.project.matches(project.as_str()) && w.workload.matches(workload.as_str()))
}

/// Whether `list` has the port; any port will do if `None`.
fn has_port(list: &[Ports], port: Option<(Proto, u16)>) -> bool {
    list.iter().any(|p| {
        port.is_none_or(|(proto, port)| {
            p.proto.is_none_or(|p| p == proto) && p.ports.contains(&port)
        })
    })
}

/// The entries of the capability in a `CapMap`.
fn entries<T: DeserializeOwned>(caps: &Value) -> Vec<T> {
    caps[CAPABILITY]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| {
            T::deserialize(v)
                .inspect_err(|e| {
                    tracing::warn!("tailscale: ignoring `{v}` in the tailnet policy: {e}");
                })
                .ok()
        })
        .collect()
}

/// A device on the tailnet.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Device {
    /// `nas.tail1234.ts.net`.
    dns_name: String,
    tags: Vec<String>,
    ip6: Ipv6Addr,
}

impl Device {
    fn machine(&self) -> &str {
        self.dns_name.split('.').next().unwrap_or_default()
    }
}

/// The tailnet as this node last saw it.
#[derive(Debug, Default)]
pub struct Tailnet {
    /// This node's name.
    host: String,
    devices: Vec<Device>,
    outbound: Vec<Outbound>,
    /// What `outbound` was read from.
    caps: Value,
}

impl Tailnet {
    /// From `ipnstate.Status`. Entries are only read again (and complained
    /// about) if they changed.
    pub fn update(&mut self, status: &Value) {
        let name = |v: &Value| {
            let name = v["DNSName"].as_str().unwrap_or_default();
            name.trim_end_matches('.').to_ascii_lowercase()
        };
        let strings = |v: &Value| -> Vec<String> {
            let all = v.as_array().into_iter().flatten();
            all.filter_map(|s| s.as_str().map(str::to_owned)).collect()
        };
        let host = name(&status["Self"]);
        host.split('.')
            .next()
            .unwrap_or_default()
            .clone_into(&mut self.host);
        self.devices = status["Peer"]
            .as_object()
            .into_iter()
            .flat_map(|p| p.values())
            .filter_map(|p| {
                let dns_name = Some(name(p)).filter(|n| !n.is_empty())?;
                let ips = strings(&p["TailscaleIPs"]);
                Some(Device {
                    dns_name,
                    tags: strings(&p["Tags"]),
                    ip6: ips.iter().find_map(|ip| ip.parse().ok())?,
                })
            })
            .collect();
        let caps = &status["Self"]["CapMap"][CAPABILITY];
        if *caps != self.caps {
            self.outbound = entries(&status["Self"]["CapMap"]);
            self.caps = caps.clone();
        }
    }

    /// Whether `from` may reach a device, on `port` or at all.
    fn may_reach(&self, from: &Workload, to: &Device, port: Option<(Proto, u16)>) -> bool {
        self.outbound.iter().any(|e| {
            on_host(e.hosts.as_ref(), &self.host)
                && has_workload(&e.src, from)
                && e.dst.iter().any(|d| d.has(to))
                && has_port(&e.ip, port)
        })
    }

    /// The address of the device called `name`, if `from` may reach it.
    pub fn resolve(&self, from: &Workload, name: &str) -> Option<Ipv6Addr> {
        let device = self.devices.iter().find(|d| d.dns_name == name)?;
        self.may_reach(from, device, None).then_some(device.ip6)
    }
}

/// Whether the device a `whois` answer is about may reach `to`, on `port` or
/// at all.
fn may_enter(whois: &Value, host: &str, to: &Workload, port: Option<(Proto, u16)>) -> bool {
    // Not `Node.CapMap`: those are the device's own attributes.
    entries::<Inbound>(&whois["CapMap"]).iter().any(|e| {
        on_host(e.hosts.as_ref(), host) && has_workload(&e.dst, to) && has_port(&e.ip, port)
    })
}

impl Tailscale {
    /// Whether the device at a tailnet address may reach a workload, on
    /// `port` or at all.
    pub async fn may_enter(
        &self,
        device: IpAddr,
        to: &Workload,
        port: Option<(Proto, u16)>,
    ) -> Result<bool> {
        let whois = self.api.whois(device).await?;
        let host = self.tailnet().host.clone();
        Ok(may_enter(&whois, &host, to, port))
    }
}

/// The workload an address belongs to.
fn workload_at(d: &Daemon, ip: Ipv6Addr) -> Result<Workload> {
    d.rt()
        .instances
        .values()
        .find(|i| i.live() && !i.orphaned && i.nets.iter().any(|a| a.ip6 == Some(ip)))
        .map(|i| (i.status.project.clone(), i.status.workload.clone()))
        .context("no workload has the address")
}

async fn decide(d: &Daemon, flow: Flow) -> Result<bool> {
    let ts = d.tailscale.as_ref().context("Tailscale is off")?;
    let port = Some((flow.proto, flow.port));
    match flow.direction {
        Direction::In => {
            let to = workload_at(d, flow.dst)?;
            ts.may_enter(flow.src.into(), &to, port).await
        }
        Direction::Out => {
            let from = workload_at(d, flow.src)?;
            let tailnet = ts.tailnet();
            let to = tailnet.devices.iter().find(|d| d.ip6 == flow.dst);
            Ok(tailnet.may_reach(&from, to.context("no device has the address")?, port))
        }
    }
}

/// Start deciding, if there is a tailnet. If that fails nobody can connect.
pub fn start(d: &Arc<Daemon>) {
    if d.tailscale.is_none() {
        return;
    }
    let started = ownlab_net::tailnet::start(&d.firewall, RECHECK, {
        let d = Arc::clone(d);
        move |flow| {
            let d = Arc::clone(&d);
            async move {
                let allowed = decide(&d, flow).await;
                tracing::debug!(?flow, ?allowed, "tailscale: connection");
                allowed.unwrap_or(false)
            }
        }
    });
    if let Err(e) = started {
        tracing::error!("tailscale: nobody can connect to or from workloads: {e:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const WEB: &str = "shop/web";

    fn workload(s: &str) -> Workload {
        let (p, w) = s.split_once('/').unwrap();
        (p.parse().unwrap(), w.parse().unwrap())
    }

    /// Whether an entry lets a device in, on a port written `tcp:80`.
    fn enters(entry: &Value, to: &str, port: &str) -> bool {
        let whois = json!({ "CapMap": { CAPABILITY: [entry] } });
        may_enter(&whois, "beast", &workload(to), Some(proto_port(port)))
    }

    fn proto_port(s: &str) -> (Proto, u16) {
        match s.split_once(':').unwrap() {
            ("tcp", p) => (Proto::Tcp, p.parse().unwrap()),
            (_, p) => (Proto::Udp, p.parse().unwrap()),
        }
    }

    #[test]
    fn entries_name_workloads_and_ports() {
        let e = json!({ "dst": ["shop/web", "blog/*"], "ip": ["tcp:80", "udp:53"] });
        assert!(enters(&e, WEB, "tcp:80"));
        assert!(enters(&e, WEB, "udp:53"));
        assert!(enters(&e, "blog/anything", "tcp:80"));
        assert!(!enters(&e, WEB, "tcp:53"));
        assert!(!enters(&e, WEB, "tcp:81"));
        assert!(!enters(&e, "shop/web2", "tcp:80"));
        assert!(!enters(&e, "other/web", "tcp:80"));
        assert!(enters(&json!({ "dst": ["*"], "ip": ["*"] }), WEB, "tcp:80"));
        let e = json!({ "dst": ["sh*/we*"], "ip": ["*"] });
        assert!(enters(&e, WEB, "udp:1"));
        assert!(!enters(&e, "blog/web", "udp:1"));
    }

    #[test]
    fn ports_are_written_as_in_grants() {
        let cases: [(&str, &[&str], &[&str]); 7] = [
            ("*", &["tcp:1", "udp:65535"], &[]),
            ("443", &["tcp:443", "udp:443"], &["tcp:442", "tcp:444"]),
            ("80-90", &["tcp:80", "udp:90"], &["tcp:79", "tcp:91"]),
            ("tcp:443", &["tcp:443"], &["udp:443", "tcp:444"]),
            ("tcp:80-90", &["tcp:80", "tcp:90"], &["udp:85", "tcp:91"]),
            ("udp:*", &["udp:1", "udp:65535"], &["tcp:1"]),
            ("tcp:*", &["tcp:1", "tcp:65535"], &["udp:1"]),
        ];
        for (ip, yes, no) in cases {
            let e = json!({ "dst": [WEB], "ip": [ip] });
            for p in yes {
                assert!(enters(&e, WEB, p), "{ip} {p}");
            }
            for p in no {
                assert!(!enters(&e, WEB, p), "{ip} {p}");
            }
        }
    }

    /// Against the model in `proofs/Ownlab/Tailnet.lean`.
    #[test]
    fn the_last_status_holds() {
        let commas = |l: Vec<String>| {
            if l.is_empty() {
                "none".to_owned()
            } else {
                l.join(",")
            }
        };
        let split = |s: &str, by: char| -> Vec<String> {
            let all = s.split(by).filter(|s| !s.is_empty() && *s != "none");
            all.map(ToOwned::to_owned).collect()
        };
        let cases = include_str!("../../testdata/tailnet.txt").split("case ");
        for case in cases.skip(1) {
            let mut t = Tailnet::default();
            let lines: Vec<&str> = case.lines().skip(1).collect();
            for step in lines.chunks(2) {
                let l: Vec<&str> = step[0].split(' ').collect();
                let peers = split(l[2], ',').into_iter().enumerate().map(|(i, p)| {
                    let p: Vec<&str> = p.split('|').collect();
                    let peer = json!({
                        "DNSName": p[0], "TailscaleIPs": split(p[1], '+'), "Tags": split(p[2], '+'),
                    });
                    (i.to_string(), peer)
                });
                let peers: serde_json::Map<String, Value> = peers.collect();
                // An entry for the hosts called this; `bad*x` is no pattern.
                let caps = split(l[1], ',').into_iter().map(|c| {
                    let host = if c == "bad" { "bad*x".to_owned() } else { c };
                    json!({ "hosts": [host], "src": ["*"], "dst": ["*"], "ip": ["*"] })
                });
                let caps: Vec<Value> = caps.collect();
                let caps = if caps.is_empty() {
                    json!({})
                } else {
                    json!({ CAPABILITY: caps })
                };
                let me = Some(l[0]).filter(|s| *s != "-").unwrap_or_default();
                t.update(&json!({ "Self": { "DNSName": me, "CapMap": caps }, "Peer": peers }));
                let outbound = t
                    .outbound
                    .iter()
                    .map(|e| e.hosts.as_ref().unwrap()[0].0.clone());
                let devices = t.devices.iter();
                let devices =
                    devices.map(|d| format!("{}|{}|{}", d.dns_name, d.ip6, d.tags.join("+")));
                let host = if t.host.is_empty() { "-" } else { &t.host };
                let (outbound, devices) = (commas(outbound.collect()), commas(devices.collect()));
                assert_eq!(
                    format!("{host} {outbound} {devices}"),
                    step[1],
                    "case {case}"
                );
            }
        }
    }

    /// Against the model in `proofs/Ownlab/Grants.lean`.
    #[test]
    fn grants_match_the_model() {
        fn read<T: DeserializeOwned>(text: &str) -> Option<T> {
            serde_json::from_str(text).ok()
        }
        let device = |words: &[&str]| Device {
            dns_name: words[0].into(),
            tags: words[1..].iter().map(ToString::to_string).collect(),
            ip6: Ipv6Addr::UNSPECIFIED,
        };
        let port = |p: &str| (p != "-").then(|| proto_port(p));
        for line in include_str!("../../testdata/grants.txt").lines().skip(2) {
            let (input, expected) = line.split_once(" = ").unwrap();
            let input: Vec<&str> = input.split(' ').collect();
            let got = match input[..] {
                ["workloads", text, w] => read(text).map(|l| has_workload(&[l], &workload(w))),
                ["ports", text, p] => read(text).map(|l| has_port(&[l], port(p))),
                ["devices", text, ref d @ ..] => read(text).map(|l: Devices| l.has(&device(d))),
                ["enter", to, p, entries] => {
                    let entries: Value = serde_json::from_str(entries).unwrap();
                    let whois = json!({ "CapMap": { CAPABILITY: entries } });
                    Some(may_enter(&whois, "beast", &workload(to), port(p)))
                }
                ["reach", from, p, entries, ref d @ ..] => {
                    let entries: Value = serde_json::from_str(entries).unwrap();
                    let mut t = Tailnet::default();
                    t.update(&json!({
                        "Self": {
                            "DNSName": "Beast.tail1.ts.net.",
                            "CapMap": { CAPABILITY: entries },
                        },
                    }));
                    Some(t.may_reach(&workload(from), &device(d), port(p)))
                }
                _ => unreachable!("{line}"),
            };
            let got = got.map_or("none".into(), |b| b.to_string());
            assert_eq!(got, expected, "{line}");
        }
    }

    #[test]
    fn hosts_limit_only_when_given() {
        let e = |hosts: Value| json!({ "hosts": hosts, "dst": [WEB], "ip": ["*"] });
        assert!(enters(&e(json!(["beast"])), WEB, "tcp:80"));
        assert!(enters(&e(json!(["be*"])), WEB, "tcp:80"));
        assert!(!enters(&e(json!(["other"])), WEB, "tcp:80"));
        assert!(!enters(&e(json!([])), WEB, "tcp:80"));
    }

    #[test]
    fn mistakes_give_nothing() {
        for e in [
            json!({ "dst": [WEB] }),
            json!({ "ip": ["*"] }),
            json!({ "dst": WEB, "ip": ["*"] }),
            json!({ "dst": ["web"], "ip": ["*"] }),
            json!({ "dst": ["shop/"], "ip": ["*"] }),
            json!({ "dst": ["s*p/web"], "ip": ["*"] }),
            json!({ "dst": [WEB], "ip": ["80/tcp"] }),
            json!({ "dst": [WEB], "ip": ["icmp:*"] }),
            json!({ "dst": [WEB], "ip": ["0"] }),
            json!({ "dst": [WEB], "ip": ["90-70"] }),
            json!({ "dst": [WEB], "ip": ["tcp:80-*"] }),
            json!({ "dst": [WEB], "ip": ["*"], "host": ["other"] }),
            // The grant itself says who.
            json!({ "src": [WEB], "dst": [WEB], "ip": ["*"] }),
            // One mistake voids the entry, not just the part it is in.
            json!({ "dst": [WEB], "ip": ["tcp:80", "oops"] }),
            json!({ "projects": ["shop"], "connect": ["web:80"] }),
            json!("*"),
        ] {
            assert!(!enters(&e, WEB, "tcp:80"), "{e}");
        }
        // Nothing granted, and an attribute of the device's own.
        let any = Some((Proto::Tcp, 80));
        let none = json!({ "CapMap": null });
        assert!(!may_enter(&none, "beast", &workload(WEB), any));
        let own = json!({ "Node": { "CapMap": { CAPABILITY: [{ "dst": ["*"], "ip": ["*"] }] } } });
        assert!(!may_enter(&own, "beast", &workload(WEB), any));
    }

    #[test]
    fn workloads_reach_devices() {
        let status = |entry: Value| {
            json!({
                "Self": { "DNSName": "beast.tail1.ts.net.", "CapMap": { CAPABILITY: [entry] } },
                "Peer": {
                    "a": { "DNSName": "nas.tail1.ts.net.", "Tags": ["tag:nas"],
                           "TailscaleIPs": ["100.64.0.2", "fd7a::2"] },
                    "b": { "DNSName": "Laptop.tail1.ts.net.",
                           "TailscaleIPs": ["100.64.0.3", "fd7a::3"] },
                }
            })
        };
        let reaches = |dst: &str, device: &str| {
            let mut t = Tailnet::default();
            t.update(&status(
                json!({ "src": ["shop/worker"], "dst": [dst], "ip": ["tcp:445"] }),
            ));
            let name = format!("{device}.tail1.ts.net");
            let to = t.devices.iter().find(|d| d.dns_name == name).unwrap();
            let may = |w: &str, p: &str| t.may_reach(&workload(w), to, Some(proto_port(p)));
            assert!(!may("shop/web", "tcp:445") && !may("shop/worker", "tcp:446"));
            // A name resolves only for who may use it.
            let ip = t.resolve(&workload("shop/worker"), &name);
            assert_eq!(ip.is_some(), may("shop/worker", "tcp:445"));
            assert!(t.resolve(&workload("shop/web"), &name).is_none());
            ip.is_some()
        };
        assert!(reaches("tag:nas", "nas") && !reaches("tag:nas", "laptop"));
        assert!(reaches("laptop", "laptop") && !reaches("laptop", "nas"));
        assert!(reaches("nas.tail1.ts.net", "nas"));
        assert!(reaches("*", "nas") && reaches("*", "laptop"));
        // What only the tailnet could tell, and what isn't by name.
        for bad in ["group:dev", "autogroup:member", "100.64.0.2", "fd7a::2"] {
            assert!(!reaches(bad, "nas"), "{bad}");
        }

        // It follows the policy.
        let mut t = Tailnet::default();
        t.update(&status(json!({ "src": ["*"], "dst": ["*"], "ip": ["*"] })));
        assert!(t.resolve(&workload(WEB), "nas.tail1.ts.net").is_some());
        t.update(&json!({ "Self": {}, "Peer": status(json!({}))["Peer"] }));
        assert!(t.resolve(&workload(WEB), "nas.tail1.ts.net").is_none());
    }
}
