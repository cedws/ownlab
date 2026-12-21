//! The nftables ruleset.
//!
//! The daemon computes a [`Policy`] from desired state and running
//! instances; [`Firewall::apply`] builds it as typed `nf_tables` messages and
//! replaces ownlab's table in a single netlink transaction, so there is
//! never a moment with partial rules. DNS-learned egress addresses live in
//! a timed set that is updated incrementally ([`Firewall::learn_egress`]).

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use ownlab_nft::{
    BaseChain, Batch, CtState, Element, Family, Field, Hook, Interface, KeyType, L4Proto, Nft,
    Reject, Rule, Ruleset, SetSpec, Value, Verdict,
};

use crate::{METADATA_IP, NON_PUBLIC, NON_PUBLIC6, S3_IP, TAILNET_IF, TAP_PREFIX, UPLINK};

/// ownlab's table, and the sets other code refers to by name.
const TABLE: &str = "ownlab";
const EGRESS_SET: &str = "egress4";
const LEARNED_SET: &str = "egress_dns4";
const LEARNED_SET6: &str = "egress_dns6";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

/// An instance's interface on one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub tap: String,
    pub ip: Ipv4Addr,
    pub ip6: Option<Ipv6Addr>,
}

/// Everything the firewall needs to know.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub endpoints: Vec<Endpoint>,
    /// East-west, which is IPv6 only: (src, dst, proto, port).
    pub allow: Vec<(Ipv6Addr, Ipv6Addr, Proto, u16)>,
    /// East-west on any port: (src, dst).
    pub allow_any: Vec<(Ipv6Addr, Ipv6Addr)>,
    /// Egress to address ranges: (src, dst range, proto, port). Callers
    /// pass ranges through [`crate::public_part`].
    pub egress: Vec<(Ipv4Addr, Ipv4Net, Proto, u16)>,
    /// Egress to any public destination (never [`NON_PUBLIC`] ranges):
    /// (src, proto, port).
    pub egress_any: Vec<(Ipv4Addr, Proto, u16)>,
    /// [`Self::egress`] over IPv6, from instances' IPv6 addresses. Callers
    /// pass ranges through [`crate::public_part6`].
    pub egress6: Vec<(Ipv6Addr, Ipv6Net, Proto, u16)>,
    /// [`Self::egress_any`] over IPv6 (never [`NON_PUBLIC6`] ranges).
    pub egress_any6: Vec<(Ipv6Addr, Proto, u16)>,
    /// Egress hostname rules: (src, pattern, proto, port). Their addresses
    /// are learned from DNS; these say which learned ones still hold when
    /// the ruleset is replaced.
    pub hosts: Vec<(Ipv4Addr, String, Proto, u16)>,
    /// Instances allowed to reach the S3 endpoint.
    pub s3_clients: Vec<Ipv4Addr>,
    /// Reachable from the tailnet, over IPv6: (instance address, proto,
    /// port).
    pub tailnet: Vec<(Ipv6Addr, Proto, u16)>,
}

impl Proto {
    fn l4(self) -> L4Proto {
        match self {
            Self::Tcp => L4Proto::Tcp,
            Self::Udp => L4Proto::Udp,
        }
    }

    fn number(self) -> u8 {
        self.l4() as u8
    }
}

/// The fields of a `src . dst . proto . port` key.
const FLOW_KEY: [KeyType; 4] = [
    KeyType::Ipv4Addr,
    KeyType::Ipv4Addr,
    KeyType::InetProto,
    KeyType::InetService,
];
/// The fields of a `dst . proto . port` or `src . proto . port` key.
const SERVICE_KEY: [KeyType; 3] = [KeyType::Ipv4Addr, KeyType::InetProto, KeyType::InetService];
/// The packet fields of a `src . dst . proto . port` key.
const FLOW_FIELDS: [Field; 4] = [
    Field::SourceAddr,
    Field::DestAddr,
    Field::L4Proto,
    Field::DestPort,
];
const FLOW6_KEY: [KeyType; 4] = [
    KeyType::Ipv6Addr,
    KeyType::Ipv6Addr,
    KeyType::InetProto,
    KeyType::InetService,
];
const SERVICE6_KEY: [KeyType; 3] = [KeyType::Ipv6Addr, KeyType::InetProto, KeyType::InetService];
const FLOW6_FIELDS: [Field; 4] = [
    Field::SourceAddr6,
    Field::DestAddr6,
    Field::L4Proto,
    Field::DestPort,
];
const SERVICE6_FIELDS: [Field; 3] = [Field::DestAddr6, Field::L4Proto, Field::DestPort];

/// `ICMPv6` neighbor discovery: router and neighbor solicitations and
/// advertisements.
const NDP: [u8; 4] = [133, 134, 135, 136];
const ECHO6_REQUEST: u8 = 128;

fn ip(a: Ipv4Addr) -> Value {
    Value::Ip(a)
}

fn flow(src: Ipv4Addr, dst: Ipv4Addr, proto: Proto, port: u16) -> Vec<Value> {
    vec![
        ip(src),
        ip(dst),
        Value::Proto(proto.number()),
        Value::Port(port),
    ]
}

fn service(addr: Ipv4Addr, proto: Proto, port: u16) -> Vec<Value> {
    vec![ip(addr), Value::Proto(proto.number()), Value::Port(port)]
}

fn flow6(src: Ipv6Addr, dst: Ipv6Addr, proto: Proto, port: u16) -> Vec<Value> {
    vec![
        Value::Ip6(src),
        Value::Ip6(dst),
        Value::Proto(proto.number()),
        Value::Port(port),
    ]
}

/// An external DNS answer an instance got: `name` was `dst` until `until`.
/// Kept whether or not a rule allowed it then, since the instance caches
/// the answer: a rule added later must allow the address it will use.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Learned {
    /// The instance, by its IPv4 address (which it asked DNS from).
    src: Ipv4Addr,
    name: String,
    dst: IpAddr,
    until: Instant,
}

/// The most answers remembered; past it, those expiring soonest go first.
const MAX_LEARNED: usize = 65_536;

impl Learned {
    /// The ports `policy`'s hostname rules allow it on.
    fn ports<'a>(&'a self, policy: &'a Policy) -> impl Iterator<Item = (Proto, u16)> + 'a {
        policy
            .hosts
            .iter()
            .filter(|(src, pattern, ..)| {
                *src == self.src && crate::host_matches(pattern, &self.name)
            })
            .map(|&(_, _, p, port)| (p, port))
    }
}

impl Policy {
    /// The flows `learned` answers allow, each once, until the latest of
    /// the answers that allow it expires.
    /// IPv6 addresses come from the instance's IPv6 address.
    fn learned_flows(
        &self,
        learned: &[Learned],
        now: Instant,
    ) -> BTreeMap<(IpAddr, IpAddr, Proto, u16), Instant> {
        let six = self.ipv6_of();
        let mut flows = BTreeMap::new();
        for l in learned.iter().filter(|l| l.until > now) {
            let src = match l.dst {
                IpAddr::V4(_) => IpAddr::V4(l.src),
                IpAddr::V6(_) => match six.get(&l.src) {
                    Some(ip6) => IpAddr::V6(*ip6),
                    None => continue,
                },
            };
            for (p, port) in l.ports(self) {
                let until = flows.entry((src, l.dst, p, port)).or_insert(l.until);
                *until = (*until).max(l.until);
            }
        }
        flows
    }

    /// Instances' IPv6 addresses, by their IPv4 ones.
    fn ipv6_of(&self) -> HashMap<Ipv4Addr, Ipv6Addr> {
        self.endpoints
            .iter()
            .filter_map(|e| Some((e.ip, e.ip6?)))
            .collect()
    }

    /// The complete ruleset, which replaces ownlab's table when applied.
    pub fn build(&self) -> Batch {
        self.build_with(&[], Instant::now())
    }

    /// The ruleset, keeping the DNS-learned addresses its hostname rules
    /// still allow (for what is left of their time).
    fn build_with(&self, learned: &[Learned], now: Instant) -> Batch {
        let mut t = Ruleset::replace(Family::Inet, TABLE);
        let rule = || Rule::new(Family::Inet);

        let endpoints = t.set(
            &SetSpec::new("endpoints", &[KeyType::Ifname, KeyType::Ipv4Addr]),
            &self
                .endpoints
                .iter()
                .map(|e| Element::new(vec![Value::Ifname(e.tap.clone()), ip(e.ip)]))
                .collect::<Vec<_>>(),
        );
        let endpoints6 = t.set(
            &SetSpec::new("endpoints6", &[KeyType::Ifname, KeyType::Ipv6Addr]),
            &self
                .endpoints
                .iter()
                .filter_map(|e| {
                    Some(Element::new(vec![
                        Value::Ifname(e.tap.clone()),
                        Value::Ip6(e.ip6?),
                    ]))
                })
                .collect::<Vec<_>>(),
        );
        let allow6 = t.set(
            &SetSpec::new("allow6", &FLOW6_KEY),
            &self
                .allow
                .iter()
                .map(|&(a, b, p, port)| Element::new(flow6(a, b, p, port)))
                .collect::<Vec<_>>(),
        );
        let allow_any6 = t.set(
            &SetSpec::new("allow_any6", &[KeyType::Ipv6Addr, KeyType::Ipv6Addr]),
            &self
                .allow_any
                .iter()
                .map(|&(a, b)| Element::new(vec![Value::Ip6(a), Value::Ip6(b)]))
                .collect::<Vec<_>>(),
        );
        let egress4 = t.set(
            &SetSpec::new(EGRESS_SET, &FLOW_KEY).interval(),
            &self
                .egress
                .iter()
                .map(|&(src, net, p, port)| {
                    Element::new(flow(src, net.network(), p, port)).to(flow(
                        src,
                        net.broadcast(),
                        p,
                        port,
                    ))
                })
                .collect::<Vec<_>>(),
        );
        let learned_flows = self.learned_flows(learned, now);
        let egress_dns4 = t.set(
            &SetSpec::new(LEARNED_SET, &FLOW_KEY).timeout(),
            &learned_flows
                .iter()
                .filter_map(|(&(src, dst, p, port), &until)| match (src, dst) {
                    (IpAddr::V4(s), IpAddr::V4(d)) => {
                        Some(Element::new(flow(s, d, p, port)).expires_in(until - now))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>(),
        );
        let egress_dns6 = t.set(
            &SetSpec::new(LEARNED_SET6, &FLOW6_KEY).timeout(),
            &learned_flows
                .iter()
                .filter_map(|(&(src, dst, p, port), &until)| match (src, dst) {
                    (IpAddr::V6(s), IpAddr::V6(d)) => {
                        Some(Element::new(flow6(s, d, p, port)).expires_in(until - now))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>(),
        );
        let egress6 = t.set(
            &SetSpec::new("egress6", &FLOW6_KEY).interval(),
            &self
                .egress6
                .iter()
                .map(|&(src, net, p, port)| {
                    Element::new(flow6(src, net.network(), p, port)).to(flow6(
                        src,
                        net.broadcast(),
                        p,
                        port,
                    ))
                })
                .collect::<Vec<_>>(),
        );
        let egress_any6 = t.set(
            &SetSpec::new("egress_any6", &SERVICE6_KEY),
            &self
                .egress_any6
                .iter()
                .map(|&(src, p, port)| {
                    Element::new(vec![
                        Value::Ip6(src),
                        Value::Proto(p.number()),
                        Value::Port(port),
                    ])
                })
                .collect::<Vec<_>>(),
        );
        let egress_any4 = t.set(
            &SetSpec::new("egress_any4", &SERVICE_KEY),
            &self
                .egress_any
                .iter()
                .map(|&(src, p, port)| Element::new(service(src, p, port)))
                .collect::<Vec<_>>(),
        );
        let s3_clients = t.set(
            &SetSpec::new("s3_clients", &[KeyType::Ipv4Addr]),
            &self
                .s3_clients
                .iter()
                .map(|&a| Element::new(vec![ip(a)]))
                .collect::<Vec<_>>(),
        );
        let tailnet6 = t.set(
            &SetSpec::new("tailnet6", &SERVICE6_KEY),
            &self
                .tailnet
                .iter()
                .map(|&(a, p, port)| {
                    Element::new(vec![
                        Value::Ip6(a),
                        Value::Proto(p.number()),
                        Value::Port(port),
                    ])
                })
                .collect::<Vec<_>>(),
        );
        let icmp6_set = |t: &mut Ruleset, types: &[u8]| {
            t.set(
                &SetSpec::anonymous(&[KeyType::IcmpType]),
                &types
                    .iter()
                    .map(|&ty| Element::new(vec![Value::IcmpType(ty)]))
                    .collect::<Vec<_>>(),
            )
        };

        let taps = Interface::Prefix(TAP_PREFIX);
        let not_taps = Interface::NotPrefix(TAP_PREFIX);
        let ts = Interface::Is(TAILNET_IF);
        let uplink = Interface::Is(UPLINK);
        let tcp_or_udp = || SetSpec::anonymous(&[KeyType::InetProto]).clone();
        let tcp_udp_elements = [
            Element::new(vec![Value::Proto(6)]),
            Element::new(vec![Value::Proto(17)]),
        ];

        // Anti-spoofing, before anything else (and before conntrack).
        t.chain(
            "prerouting",
            Some(BaseChain::new(Hook::Prerouting, -300, Verdict::Accept)),
        );
        // IPv6: neighbor discovery (from link-local or unspecified
        // addresses), then only the instance's own address.
        let ndp = icmp6_set(&mut t, &NDP);
        t.rule(
            "prerouting",
            &rule().iif(taps).icmpv6_type_in(&ndp).accept(),
        );
        t.rule(
            "prerouting",
            &rule()
                .iif(taps)
                .lookup(&[Field::InterfaceIn, Field::SourceAddr6], &endpoints6, true)
                .drop(),
        );
        t.rule(
            "prerouting",
            &rule()
                .iif(taps)
                .ethertype_ipv4()
                .lookup(&[Field::InterfaceIn, Field::SourceAddr], &endpoints, true)
                .drop(),
        );

        // Traffic to the daemon itself.
        t.chain(
            "input",
            Some(BaseChain::new(Hook::Input, 0, Verdict::Accept)),
        );
        // From the tailnet: DNS only.
        t.rule(
            "input",
            &rule()
                .iif(ts)
                .ct_state(&[CtState::Established, CtState::Related])
                .accept(),
        );
        let l4 = t.set(&tcp_or_udp(), &tcp_udp_elements);
        t.rule(
            "input",
            &rule()
                .iif(ts)
                .lookup(&[Field::L4Proto], &l4, false)
                .dest_port(53)
                .accept(),
        );
        t.rule("input", &rule().iif(ts).icmp_echo_request().accept());
        t.rule("input", &rule().iif(ts).count().drop());
        t.rule("input", &rule().iif(not_taps).accept());
        t.rule(
            "input",
            &rule()
                .ct_state(&[CtState::Established, CtState::Related])
                .accept(),
        );
        t.rule(
            "input",
            &rule()
                .dest(METADATA_IP)
                .l4proto(L4Proto::Tcp)
                .dest_port(80)
                .accept(),
        );
        t.rule(
            "input",
            &rule()
                .dest(S3_IP)
                .l4proto(L4Proto::Tcp)
                .dest_port(80)
                .lookup(&[Field::SourceAddr], &s3_clients, false)
                .accept(),
        );
        let services = t.set(
            &SetSpec::anonymous(&[KeyType::Ipv4Addr]),
            &[
                Element::new(vec![ip(METADATA_IP)]),
                Element::new(vec![ip(S3_IP)]),
            ],
        );
        let l4 = t.set(&tcp_or_udp(), &tcp_udp_elements);
        t.rule(
            "input",
            &rule()
                .lookup(&[Field::DestAddr], &services, true)
                .lookup(&[Field::L4Proto], &l4, false)
                .dest_port(53)
                .accept(),
        );
        t.rule("input", &rule().icmp_echo_request().accept());
        // IPv6 instances find and ping their gateway.
        let icmp6 = icmp6_set(&mut t, &[ECHO6_REQUEST, 133, 134, 135, 136]);
        t.rule("input", &rule().icmpv6_type_in(&icmp6).accept());
        t.rule("input", &rule().count().drop());

        // Routed traffic: east-west and egress. Egress leaves through the
        // uplink to the relay (see `crate::egress`), with source addresses
        // intact: the relay attributes flows by them.
        t.chain(
            "forward",
            Some(BaseChain::new(Hook::Forward, 0, Verdict::Drop)),
        );
        t.rule(
            "forward",
            &rule()
                .ct_state(&[CtState::Established, CtState::Related])
                .accept(),
        );
        t.rule("forward", &rule().ct_state(&[CtState::Invalid]).drop());
        t.rule(
            "forward",
            &rule()
                .iif(taps)
                .oif(taps)
                .lookup(&FLOW6_FIELDS, &allow6, false)
                .accept(),
        );
        t.rule(
            "forward",
            &rule()
                .iif(taps)
                .oif(taps)
                .lookup(&[Field::SourceAddr6, Field::DestAddr6], &allow_any6, false)
                .accept(),
        );
        t.rule(
            "forward",
            &rule()
                .iif(ts)
                .oif(taps)
                .lookup(&SERVICE6_FIELDS, &tailnet6, false)
                .accept(),
        );
        for set in [&egress6, &egress_dns6] {
            t.rule(
                "forward",
                &rule()
                    .iif(taps)
                    .oif(uplink)
                    .lookup(&FLOW6_FIELDS, set, false)
                    .accept(),
            );
        }
        let non_public6 = t.set(
            &SetSpec::anonymous(&[KeyType::Ipv6Addr]).interval(),
            &ownlab_nft::ranges6(NON_PUBLIC6),
        );
        t.rule(
            "forward",
            &rule()
                .iif(taps)
                .oif(uplink)
                .lookup(&[Field::DestAddr6], &non_public6, true)
                .lookup(
                    &[Field::SourceAddr6, Field::L4Proto, Field::DestPort],
                    &egress_any6,
                    false,
                )
                .accept(),
        );
        for set in [&egress4, &egress_dns4] {
            t.rule(
                "forward",
                &rule()
                    .iif(taps)
                    .oif(uplink)
                    .lookup(&FLOW_FIELDS, set, false)
                    .accept(),
            );
        }
        let non_public = t.set(
            &SetSpec::anonymous(&[KeyType::Ipv4Addr]).interval(),
            &ownlab_nft::ranges(NON_PUBLIC),
        );
        t.rule(
            "forward",
            &rule()
                .iif(taps)
                .oif(uplink)
                .lookup(&[Field::DestAddr], &non_public, true)
                .lookup(
                    &[Field::SourceAddr, Field::L4Proto, Field::DestPort],
                    &egress_any4,
                    false,
                )
                .accept(),
        );
        // Refuse what instances may not send rather than dropping it, so
        // clients fail at once ("connection refused") instead of timing out.
        t.rule(
            "forward",
            &rule()
                .iif(taps)
                .l4proto(L4Proto::Tcp)
                .count()
                .reject(Reject::TcpReset),
        );
        t.rule(
            "forward",
            &rule().iif(taps).count().reject(Reject::AdminProhibited),
        );
        t.rule("forward", &rule().count().drop());
        t.into_batch()
    }
}

/// The addresses of a DNS answer an egress hostname rule may reach. A
/// hostname rule means a public host: a name whose records point into the
/// host's LAN, tailnet, or other non-public space (DNS rebinding, or a
/// domain someone else controls under a wildcard) must not open a path
/// there. Only a CIDR rule names such a range.
fn public_addresses(addrs: &[(IpAddr, u32)]) -> Vec<(IpAddr, u32)> {
    addrs
        .iter()
        .filter(|(ip, _)| crate::is_public(*ip))
        .copied()
        .collect()
}

/// How long a learned address stays allowed: a little longer than the
/// record's TTL, so connections opened right before expiry still work.
fn learned_ttl(ttl: u32) -> Duration {
    Duration::from_secs(u64::from(ttl.clamp(60, 86_400) + 30))
}

/// Applies policies through `nf_tables` netlink.
#[derive(Debug, Clone)]
pub struct Firewall {
    nft: Arc<Nft>,
    /// What DNS answers allowed, so replacing the ruleset keeps it: a
    /// client that cached the answer won't look the name up again.
    learned: Arc<Mutex<Vec<Learned>>>,
    /// Instances' IPv6 addresses by their IPv4 ones, as last applied.
    ipv6_of: Arc<Mutex<HashMap<Ipv4Addr, Ipv6Addr>>>,
}

impl Firewall {
    /// Connect to `nf_tables` in the current network namespace.
    pub fn new() -> Result<Self> {
        Ok(Self {
            nft: Arc::new(Nft::new().context("connecting to nf_tables")?),
            learned: Arc::default(),
            ipv6_of: Arc::default(),
        })
    }

    async fn apply_batch(&self, batch: Batch) -> Result<()> {
        let nft = Arc::clone(&self.nft);
        tokio::task::spawn_blocking(move || nft.apply(&batch))
            .await
            .context("nf_tables task failed")?
            .map_err(Into::into)
    }

    /// Atomically replace the ruleset. Addresses from DNS answers that
    /// haven't expired are allowed wherever the policy's hostname rules
    /// allow their names, so adding, removing, or re-adding a rule takes
    /// effect at once even though instances cache their answers.
    pub async fn apply(&self, policy: &Policy) -> Result<()> {
        let now = Instant::now();
        let batch = {
            let mut learned = self.learned.lock().expect("learned lock");
            learned.retain(|l| l.until > now && policy.endpoints.iter().any(|e| e.ip == l.src));
            *self.ipv6_of.lock().expect("ipv6_of lock") = policy.ipv6_of();
            policy.build_with(&learned, now)
        };
        self.apply_batch(batch)
            .await
            .context("loading the firewall rules")
    }

    /// Remember that `src` resolved `name` to `addrs` (with their TTLs),
    /// and allow it to reach them on `ports` (from the rules matching
    /// `name`, possibly none) until they expire.
    pub async fn learn_egress(
        &self,
        src: Ipv4Addr,
        name: &str,
        addrs: &[(IpAddr, u32)],
        ports: &[(Proto, u16)],
    ) -> Result<()> {
        let public = public_addresses(addrs);
        if public.is_empty() {
            return Ok(());
        }
        {
            let now = Instant::now();
            let mut learned = self.learned.lock().expect("learned lock");
            learned.retain(|l| l.until > now);
            for &(dst, ttl) in &public {
                let until = now + learned_ttl(ttl);
                match learned
                    .iter_mut()
                    .find(|l| l.src == src && l.dst == dst && l.name == name)
                {
                    Some(l) => l.until = l.until.max(until),
                    None => learned.push(Learned {
                        src,
                        name: name.to_owned(),
                        dst,
                        until,
                    }),
                }
            }
            if learned.len() > MAX_LEARNED {
                learned.sort_by_key(|l| std::cmp::Reverse(l.until));
                learned.truncate(MAX_LEARNED);
            }
        }
        if ports.is_empty() {
            return Ok(());
        }
        let src6 = self
            .ipv6_of
            .lock()
            .expect("ipv6_of lock")
            .get(&src)
            .copied();
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for &(addr, ttl) in &public {
            let ttl = learned_ttl(ttl);
            for &(p, port) in ports {
                match (addr, src6) {
                    (IpAddr::V4(a), _) => {
                        v4.push(Element::new(flow(src, a, p, port)).expires_in(ttl));
                    }
                    (IpAddr::V6(a), Some(s6)) => {
                        v6.push(Element::new(flow6(s6, a, p, port)).expires_in(ttl));
                    }
                    (IpAddr::V6(_), None) => {}
                }
            }
        }
        for (set, elements) in [(LEARNED_SET, v4), (LEARNED_SET6, v6)] {
            if elements.is_empty() {
                continue;
            }
            self.apply_batch(ownlab_nft::elements_batch(
                Family::Inet,
                TABLE,
                set,
                &elements,
            ))
            .await
            .context("learning egress addresses")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn policies_build_into_one_transaction() {
        // What the rules mean is checked against the kernel, by
        // `tests/egress.rs`; this covers building at all.
        let p = Policy {
            endpoints: vec![Endpoint {
                tap: "tiabc".into(),
                ip: ip("10.80.0.2"),
                ip6: Some("fd00:0:0:1::2".parse().unwrap()),
            }],
            allow: vec![(
                "fd00:0:0:1::2".parse().unwrap(),
                "fd00:0:0:1::3".parse().unwrap(),
                Proto::Tcp,
                5432,
            )],
            egress: vec![(
                ip("10.80.0.2"),
                "1.2.3.0/24".parse().unwrap(),
                Proto::Tcp,
                443,
            )],
            ..Policy::default()
        };
        let full = p.build();
        let empty = Policy::default().build();
        assert!(!empty.is_empty());
        // Elements are separate messages, so more policy is more messages.
        assert!(full.len() > empty.len());
    }

    #[test]
    fn hostname_rules_never_learn_non_public_addresses() {
        let a = |s: &str| s.parse::<IpAddr>().unwrap();
        let answer = [
            (a("93.184.216.34"), 300),
            (a("10.1.2.3"), 300),
            (a("192.168.1.10"), 300),
            (a("100.100.1.1"), 300),
            (a("169.254.169.254"), 300),
            (a("127.0.0.1"), 300),
            (a("8.8.8.8"), 60),
            (a("2606:4700::6810:84e5"), 60),
            (a("fd7a:115c:a1e0::1"), 60),
            (a("::ffff:10.0.0.1"), 60),
            (a("fe80::1"), 60),
        ];
        assert_eq!(
            public_addresses(&answer),
            [
                (a("93.184.216.34"), 300),
                (a("8.8.8.8"), 60),
                (a("2606:4700::6810:84e5"), 60)
            ]
        );
    }

    #[test]
    fn learned_addresses_follow_the_hostname_rules() {
        let now = Instant::now();
        let learned = |name: &str, secs| Learned {
            src: ip("10.80.0.4"),
            name: name.into(),
            dst: "172.67.216.170".parse().unwrap(),
            until: now + Duration::from_secs(secs),
        };
        let p = Policy {
            hosts: vec![
                (ip("10.80.0.4"), "*.example.com".into(), Proto::Tcp, 443),
                (ip("10.80.0.4"), "www.example.com".into(), Proto::Udp, 443),
                (ip("10.80.0.9"), "example.org".into(), Proto::Tcp, 443),
            ],
            ..Policy::default()
        };
        let ports = |l: &Learned| l.ports(&p).collect::<Vec<_>>();
        assert_eq!(
            ports(&learned("www.example.com", 60)),
            [(Proto::Tcp, 443), (Proto::Udp, 443)]
        );
        // Another name, or another instance's rule, allows nothing.
        assert_eq!(ports(&learned("example.org", 60)), []);
        assert_eq!(
            learned("www.example.com", 60)
                .ports(&Policy::default())
                .count(),
            0
        );

        // Live answers a rule allows are in the rebuilt set; expired or
        // unmatched ones are not.
        let kept = p.build_with(&[learned("www.example.com", 60)], now);
        let expired = p.build_with(&[learned("www.example.com", 0)], now);
        let unmatched = p.build_with(&[learned("example.org", 60)], now);
        assert!(kept.len() > expired.len());
        assert_eq!(expired.len(), unmatched.len());
        assert_eq!(expired.len(), p.build().len());
    }

    #[test]
    fn tailnet_addresses() {
        assert!(crate::is_tailnet(ip("100.64.0.1")));
        assert!(crate::is_tailnet(ip("100.127.255.254")));
        assert!(!crate::is_tailnet(ip("100.128.0.1")));
        assert!(!crate::is_tailnet(ip("10.80.0.2")));
    }
}
