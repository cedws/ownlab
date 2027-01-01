//! The nftables ruleset.
//!
//! The daemon computes a [`Policy`] from desired state and running
//! instances; [`Firewall::apply`] builds it as typed `nf_tables` messages and
//! replaces ownlab's table in a single netlink transaction, so there is
//! never a moment with partial rules. DNS-learned egress addresses live in
//! a timed set that is updated incrementally ([`Firewall::learn_egress`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use ownlab_nft::{
    BaseChain, Batch, CtState, Element, Family, Field, Hook, Interface, KeyType, L4Proto, Nft,
    Reject, Rule, Ruleset, SetSpec, Value, Verdict,
};

use crate::limit::Owners;
use crate::{METADATA_IP, NON_PUBLIC, NON_PUBLIC6, S3_IP, TAILNET_IF, TAP_PREFIX, UPLINK};

/// ownlab's table, and the sets other code refers to by name.
const TABLE: &str = "ownlab";
const LEARNED_SET: &str = "egress_dns4";
const LEARNED_SET6: &str = "egress_dns6";
/// Flows from the tailnet that were asked about and allowed.
const CONNECTED_SET6: &str = "connected6";
/// The queues connections from and to the tailnet are held in
/// ([`crate::tailnet`]).
pub(crate) const FROM_TAILNET_QUEUE: u16 = 1;
pub(crate) const TO_TAILNET_QUEUE: u16 = 2;
/// Marks held packets that were refused.
pub(crate) const REFUSED_MARK: u32 = 1;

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
    /// What its project is called: what one project uses is limited.
    pub project: Arc<str>,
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
    /// Instances the tailnet may reach, over IPv6. Each connection is asked
    /// about ([`crate::tailnet`]), as are those instances open to the
    /// tailnet.
    pub tailnet: Vec<Ipv6Addr>,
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
const FLOW_KEY: [KeyType; 4] = flow_key(KeyType::Ipv4Addr);
const FLOW6_KEY: [KeyType; 4] = flow_key(KeyType::Ipv6Addr);
/// The fields of an `address . proto . port` key.
const SERVICE_KEY: [KeyType; 3] = [KeyType::Ipv4Addr, KeyType::InetProto, KeyType::InetService];
const SERVICE6_KEY: [KeyType; 3] = [KeyType::Ipv6Addr, KeyType::InetProto, KeyType::InetService];
/// The packet fields of a `src . dst . proto . port` key.
const FLOW_FIELDS: [Field; 4] = [
    Field::SourceAddr,
    Field::DestAddr,
    Field::L4Proto,
    Field::DestPort,
];
const FLOW6_FIELDS: [Field; 4] = [
    Field::SourceAddr6,
    Field::DestAddr6,
    Field::L4Proto,
    Field::DestPort,
];

const fn flow_key(addr: KeyType) -> [KeyType; 4] {
    [addr, addr, KeyType::InetProto, KeyType::InetService]
}

/// `ICMPv6` neighbor discovery: router and neighbor solicitations and
/// advertisements.
const NDP: [u8; 4] = [133, 134, 135, 136];
const ECHO6_REQUEST: u8 = 128;
/// Where neighbor discovery comes from, besides an instance's own address:
/// link-local addresses, and none while it has no address yet.
const NDP_SOURCES: [Ipv6Net; 2] = [
    crate::net6([0, 0, 0, 0, 0, 0, 0, 0], 128),
    crate::net6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
];

fn flow(src: impl Into<Value>, dst: impl Into<Value>, proto: Proto, port: u16) -> Vec<Value> {
    let mut key = vec![src.into()];
    key.extend(service(dst, proto, port));
    key
}

fn service(addr: impl Into<Value>, proto: Proto, port: u16) -> Vec<Value> {
    vec![addr.into(), Value::Proto(proto.number()), Value::Port(port)]
}

/// The elements with the keys `key` makes of `items`.
fn elements<T: Copy>(items: &[T], key: impl Fn(T) -> Vec<Value>) -> Vec<Element> {
    items.iter().map(|&i| Element::new(key(i))).collect()
}

/// `rules` without the host bits their ranges may have as written
/// (`10.1.2.3/8`), which `trunc` clears.
fn canonical<A: Copy, N>(
    rules: &[(A, N, Proto, u16)],
    trunc: impl Fn(&N) -> N,
) -> Vec<(A, N, Proto, u16)> {
    rules
        .iter()
        .map(|(src, net, p, port)| (*src, trunc(net), *p, *port))
        .collect()
}

/// `rules` (source, range, proto, port) without the ranges that lie within
/// another one for the same source and port, which say nothing new.
/// `nf_tables` refuses a set of ranges with one of those, and with it the
/// whole ruleset. The ranges have no host bits set; `supernet` is the one a
/// bit wider.
fn outermost<A, N>(
    rules: &[(A, N, Proto, u16)],
    supernet: impl Fn(&N) -> Option<N>,
) -> Vec<(A, N, Proto, u16)>
where
    A: Copy + Eq + Hash,
    N: Copy + Eq + Hash,
{
    let all: HashSet<_> = rules.iter().copied().collect();
    let mut seen = HashSet::new();
    rules
        .iter()
        .copied()
        .filter(|&(src, net, p, port)| {
            !std::iter::successors(supernet(&net), &supernet)
                .any(|wider| all.contains(&(src, wider, p, port)))
        })
        .filter(|rule| seen.insert(*rule))
        .collect()
}

/// The external DNS answers instances got: (instance, address, name), and
/// until when the name was that address. An instance is known by its IPv4
/// address (which it asks DNS from). Answers are kept whether or not a rule
/// allowed them then, since the instance caches them: a rule added later
/// must allow the address it will use.
type Learned = BTreeMap<(Ipv4Addr, IpAddr, String), Instant>;

/// The most answers remembered; past it, those expiring soonest go first.
const MAX_LEARNED: usize = 65_536;

/// The most remembered for one project: its own go first.
const MAX_PROJECT_LEARNED: usize = 16_384;

/// The table that counts connections. The policy's is replaced with every
/// change, and would forget them.
const COUNT_TABLE: &str = "ownlab-count";

/// The most connections the kernel tracks for one project, of each IP
/// version. All projects share its table, and when that is full nobody can
/// connect to anything any more.
fn max_connections(tracked: u32) -> u32 {
    (tracked / 8).clamp(1024, 16_384)
}

/// Drop new connections from a project that has `limit` already.
fn count_rules(limit: u32) -> Batch {
    let mut t = Ruleset::replace(Family::Inet, COUNT_TABLE);
    let taps = Interface::Prefix(TAP_PREFIX);
    // By project: each has a /24 and a /64 (see `crate::ipam`).
    let v4 = t.set(
        &SetSpec::new("project4", &[KeyType::Ipv4Addr]).dynamic(),
        &[],
    );
    let v6 = t.set(
        &SetSpec::new("project6", &[KeyType::Ipv6Addr]).dynamic(),
        &[],
    );
    // After connection tracking has seen the packet, before everything else.
    t.chain(
        "count",
        Some(BaseChain::new(Hook::Prerouting, -150, Verdict::Accept)),
    );
    let new = || Rule::new(Family::Inet).iif(taps).ct_state(&[CtState::New]);
    for (mask, set) in [
        (Ipv4Addr::new(255, 255, 255, 0).into(), &v4),
        (Ipv6Addr::new(!0, !0, !0, !0, 0, 0, 0, 0).into(), &v6),
    ] {
        // The mark says it has been counted: a connection is new until it is
        // answered, however many packets that takes.
        let uncounted = new().ct_marked(0);
        t.rule(
            "count",
            &uncounted.connections_over(mask, set, limit).count().drop(),
        );
    }
    t.rule("count", &new().set_ct_mark(1));
    t.into_batch()
}

impl Policy {
    /// The ports `src`'s hostname rules allow `name` on.
    fn ports(&self, src: Ipv4Addr, name: &str) -> impl Iterator<Item = (Proto, u16)> {
        self.hosts
            .iter()
            .filter(move |(s, pattern, ..)| *s == src && crate::host_matches(pattern, name))
            .map(|&(_, _, p, port)| (p, port))
    }

    /// The elements of [`LEARNED_SET`] and [`LEARNED_SET6`]: the flows that
    /// `learned` answers allow, each once, until the latest of the answers
    /// that allow it expires. IPv6 addresses are reached from the
    /// instance's IPv6 address.
    fn learned_flows<'a>(
        &self,
        learned: impl IntoIterator<Item = (&'a (Ipv4Addr, IpAddr, String), &'a Instant)>,
        now: Instant,
    ) -> (Vec<Element>, Vec<Element>) {
        let six = self.ipv6_of();
        let (mut v4, mut v6) = (BTreeMap::new(), BTreeMap::new());
        for ((src, dst, name), &until) in learned {
            for (p, port) in self.ports(*src, name).filter(|_| until > now) {
                let known = match (dst, six.get(src)) {
                    (IpAddr::V4(dst), _) => v4.entry((*src, *dst, p, port)).or_insert(until),
                    (IpAddr::V6(dst), Some(src)) => {
                        v6.entry((*src, *dst, p, port)).or_insert(until)
                    }
                    (IpAddr::V6(_), None) => continue,
                };
                *known = until.max(*known);
            }
        }
        let timed = |key, until| Element::new(key).expires_in(until - now);
        (
            v4.into_iter()
                .map(|((s, d, p, port), until)| timed(flow(s, d, p, port), until))
                .collect(),
            v6.into_iter()
                .map(|((s, d, p, port), until)| timed(flow(s, d, p, port), until))
                .collect(),
        )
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
        self.build_with(&Learned::new(), Instant::now())
    }

    /// The ruleset, keeping the DNS-learned addresses its hostname rules
    /// still allow (for what is left of their time).
    fn build_with(&self, learned: &Learned, now: Instant) -> Batch {
        let mut t = Ruleset::replace(Family::Inet, TABLE);
        let rule = || Rule::new(Family::Inet);

        let endpoints = t.set(
            &SetSpec::new("endpoints", &[KeyType::Ifname, KeyType::Ipv4Addr]),
            &self
                .endpoints
                .iter()
                .map(|e| Element::new(vec![Value::Ifname(e.tap.clone()), e.ip.into()]))
                .collect::<Vec<_>>(),
        );
        let endpoints6 = t.set(
            &SetSpec::new("endpoints6", &[KeyType::Ifname, KeyType::Ipv6Addr]),
            &self
                .endpoints
                .iter()
                .filter_map(|e| Some((e, e.ip6?)))
                .map(|(e, ip6)| Element::new(vec![Value::Ifname(e.tap.clone()), ip6.into()]))
                .collect::<Vec<_>>(),
        );
        let instances6 = t.set(
            &SetSpec::new("instances6", &[KeyType::Ipv6Addr]),
            &self
                .endpoints
                .iter()
                .filter_map(|e| Some(Element::new(vec![e.ip6?.into()])))
                .collect::<Vec<_>>(),
        );
        let allow6 = t.set(
            &SetSpec::new("allow6", &FLOW6_KEY),
            &elements(&self.allow, |(a, b, p, port)| flow(a, b, p, port)),
        );
        let allow_any6 = t.set(
            &SetSpec::new("allow_any6", &[KeyType::Ipv6Addr, KeyType::Ipv6Addr]),
            &elements(&self.allow_any, |(a, b)| vec![a.into(), b.into()]),
        );
        let s3_clients = t.set(
            &SetSpec::new("s3_clients", &[KeyType::Ipv4Addr]),
            &elements(&self.s3_clients, |a| vec![a.into()]),
        );
        let tailnet6 = t.set(
            &SetSpec::new("tailnet6", &[KeyType::Ipv6Addr]),
            &elements(&self.tailnet, |a| vec![a.into()]),
        );

        // Empty in every new ruleset, so that a change has open connections
        // asked about again.
        let connected6 = t.set(&SetSpec::new(CONNECTED_SET6, &FLOW6_KEY).timeout(), &[]);

        // Egress: to ranges, to addresses learned from DNS, to anything
        // public; and who has hostname rules at all.
        let egress4 = t.set(
            &SetSpec::new("egress4", &FLOW_KEY).interval(),
            &outermost(&canonical(&self.egress, Ipv4Net::trunc), Ipv4Net::supernet)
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
        let egress6 = t.set(
            &SetSpec::new("egress6", &FLOW6_KEY).interval(),
            &outermost(&canonical(&self.egress6, Ipv6Net::trunc), Ipv6Net::supernet)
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
        let (learned4, learned6) = self.learned_flows(learned, now);
        let learned4 = t.set(&SetSpec::new(LEARNED_SET, &FLOW_KEY).timeout(), &learned4);
        let learned6 = t.set(&SetSpec::new(LEARNED_SET6, &FLOW6_KEY).timeout(), &learned6);
        let egress_any4 = t.set(
            &SetSpec::new("egress_any4", &SERVICE_KEY),
            &elements(&self.egress_any, |(src, p, port)| service(src, p, port)),
        );
        let egress_any6 = t.set(
            &SetSpec::new("egress_any6", &SERVICE6_KEY),
            &elements(&self.egress_any6, |(src, p, port)| service(src, p, port)),
        );
        let hosts: BTreeSet<_> = self
            .hosts
            .iter()
            .map(|&(s, _, p, port)| (s, p, port))
            .collect();
        let hosts: Vec<_> = hosts.into_iter().collect();
        let six = self.ipv6_of();
        let hosts4 = t.set(
            &SetSpec::new("egress_hosts4", &SERVICE_KEY),
            &elements(&hosts, |(src, p, port)| service(src, p, port)),
        );
        let hosts6 = t.set(
            &SetSpec::new("egress_hosts6", &SERVICE6_KEY),
            &hosts
                .iter()
                .filter_map(|&(src, p, port)| Some(Element::new(service(*six.get(&src)?, p, port))))
                .collect::<Vec<_>>(),
        );
        let non_public4 = t.set(
            &SetSpec::anonymous(&[KeyType::Ipv4Addr]).interval(),
            &ownlab_nft::ranges(NON_PUBLIC),
        );
        let non_public6 = t.set(
            &SetSpec::anonymous(&[KeyType::Ipv6Addr]).interval(),
            &ownlab_nft::ranges6(NON_PUBLIC6),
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
        let ndp_sources = t.set(
            &SetSpec::anonymous(&[KeyType::Ipv6Addr]).interval(),
            &ownlab_nft::ranges6(&NDP_SOURCES),
        );
        t.rule(
            "prerouting",
            &rule()
                .iif(taps)
                .icmpv6_type_in(&ndp)
                .lookup(&[Field::SourceAddr6], &ndp_sources, false)
                .accept(),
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
                Element::new(vec![METADATA_IP.into()]),
                Element::new(vec![S3_IP.into()]),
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
        //
        // Policy is checked for every packet from the side that opened a
        // connection, not just the first, so that removing a rule ends the
        // connections it allowed. Replies need no rule of their own.
        t.chain(
            "forward",
            Some(BaseChain::new(Hook::Forward, 0, Verdict::Drop)),
        );
        t.rule("forward", &rule().ct_state(&[CtState::Related]).accept());
        t.rule(
            "forward",
            &rule().ct_state(&[CtState::Established]).ct_reply().accept(),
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
        // With the tailnet: whoever decides on held packets says yes for a
        // while. When that expires the connection's next packet is held
        // again: that is how access ends.
        let from_tailnet = || {
            rule()
                .iif(ts)
                .oif(taps)
                .lookup(&[Field::DestAddr6], &tailnet6, false)
        };
        let to_tailnet = || rule().iif(taps).oif(ts).ipv6();
        for (packets, queue) in [
            (&from_tailnet as &dyn Fn() -> Rule, FROM_TAILNET_QUEUE),
            (&to_tailnet, TO_TAILNET_QUEUE),
        ] {
            let refused = || packets().marked(REFUSED_MARK);
            t.rule(
                "forward",
                &refused()
                    .l4proto(L4Proto::Tcp)
                    .count()
                    .reject(Reject::TcpReset),
            );
            t.rule(
                "forward",
                &refused().count().reject(Reject::AdminProhibited),
            );
            t.rule(
                "forward",
                &packets().lookup(&FLOW6_FIELDS, &connected6, false).accept(),
            );
            let l4 = t.set(&tcp_or_udp(), &tcp_udp_elements);
            t.rule(
                "forward",
                &packets()
                    .lookup(&[Field::L4Proto], &l4, false)
                    .count()
                    .queue(queue),
            );
        }
        let egress = || rule().iif(taps).oif(uplink);
        for (fields, ranges, learned, any, hosts, non_public) in [
            (
                &FLOW_FIELDS,
                &egress4,
                &learned4,
                &egress_any4,
                &hosts4,
                &non_public4,
            ),
            (
                &FLOW6_FIELDS,
                &egress6,
                &learned6,
                &egress_any6,
                &hosts6,
                &non_public6,
            ),
        ] {
            let [src, dst, proto, port] = *fields;
            for set in [ranges, learned] {
                t.rule("forward", &egress().lookup(fields, set, false).accept());
            }
            t.rule(
                "forward",
                &egress()
                    .lookup(&[dst], non_public, true)
                    .lookup(&[src, proto, port], any, false)
                    .accept(),
            );
            // Learned addresses expire, connections to them don't: they
            // last as long as the instance has a hostname rule for the port.
            t.rule(
                "forward",
                &egress()
                    .ct_state(&[CtState::Established])
                    .lookup(&[src, proto, port], hosts, false)
                    .accept(),
            );
        }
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

        // The tailnet knows the node, not its instances: what they send
        // there comes from the node.
        t.chain("postrouting", Some(BaseChain::source_nat()));
        t.rule(
            "postrouting",
            &rule()
                .oif(ts)
                .lookup(&[Field::SourceAddr6], &instances6, false)
                .masquerade(),
        );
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

/// Take in an answer: `src` resolved `name` to `addrs` (with their TTLs).
/// Returns those that may be reached. Of the instances that are `own`, the
/// project of `src`, at most `max_own` answers are kept, and `max` in total:
/// those that last the longest.
fn learn(
    learned: &mut Learned,
    (src, name): (Ipv4Addr, &str),
    addrs: &[(IpAddr, u32)],
    now: Instant,
    own: impl Fn(Ipv4Addr) -> bool,
    (max_own, max): (usize, usize),
) -> Vec<(IpAddr, u32)> {
    let public = public_addresses(addrs);
    if public.is_empty() {
        return public;
    }
    learned.retain(|_, until| *until > now);
    for &(dst, ttl) in &public {
        let until = now + learned_ttl(ttl);
        let known = learned.entry((src, dst, name.to_owned())).or_insert(until);
        *known = until.max(*known);
    }
    keep_longest(learned, own, max_own);
    keep_longest(learned, |_| true, max);
    public
}

/// Of the answers that instances among `of` got, keep the `max` that last the
/// longest.
fn keep_longest(learned: &mut Learned, of: impl Fn(Ipv4Addr) -> bool, max: usize) {
    if learned.keys().filter(|(src, ..)| of(*src)).count() <= max {
        return;
    }
    let (mut some, rest): (Vec<_>, Vec<_>) = std::mem::take(learned)
        .into_iter()
        .partition(|((src, ..), _)| of(*src));
    some.sort_by_key(|(_, until)| std::cmp::Reverse(*until));
    some.truncate(max);
    learned.extend(rest);
    learned.extend(some);
}

/// Forget the answers that expired, and those of instances that are gone.
fn forget(learned: &mut Learned, endpoints: &[Endpoint], now: Instant) {
    learned.retain(|(src, ..), until| *until > now && endpoints.iter().any(|e| e.ip == *src));
}

/// Applies policies through `nf_tables` netlink.
#[derive(Debug, Clone)]
pub struct Firewall {
    nft: Arc<Nft>,
    /// Held while the kernel's rules change, so they always match it.
    state: Arc<tokio::sync::Mutex<State>>,
    owners: Owners,
}

#[derive(Debug, Default)]
struct State {
    /// As last applied.
    policy: Policy,
    /// Kept when the ruleset is replaced: a client that cached an answer
    /// won't look the name up again.
    learned: Learned,
}

impl Firewall {
    /// Connect to `nf_tables` in the current network namespace.
    pub fn new() -> Result<Self> {
        Ok(Self {
            nft: Arc::new(Nft::new().context("connecting to nf_tables")?),
            state: Arc::default(),
            owners: Owners::default(),
        })
    }

    /// Whose each instance's addresses are, by the policy as last applied.
    pub fn owners(&self) -> &Owners {
        &self.owners
    }

    /// From now on, limit how many connections each project has. They are
    /// counted from here on, across changes of the policy.
    pub async fn limit_connections(&self) -> Result<()> {
        let tracked = std::fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_max");
        let tracked = tracked.ok().and_then(|n| n.trim().parse().ok());
        self.limit_connections_to(max_connections(tracked.unwrap_or(65_536)))
            .await
    }

    /// [`Self::limit_connections`], to a number of them.
    pub async fn limit_connections_to(&self, limit: u32) -> Result<()> {
        self.apply_batch(count_rules(limit))
            .await
            .context("limiting connections")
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
        let mut state = self.state.lock().await;
        let now = Instant::now();
        forget(&mut state.learned, &policy.endpoints, now);
        state.policy = policy.clone();
        let addresses = policy.endpoints.iter().flat_map(|e| {
            let ips = [Some(IpAddr::V4(e.ip)), e.ip6.map(IpAddr::V6)];
            ips.into_iter().flatten().map(|ip| (ip, e.project.clone()))
        });
        self.owners.set(addresses.collect());
        self.apply_batch(policy.build_with(&state.learned, now))
            .await
            .context("loading the firewall rules")
    }

    /// Let `src` connect to `dst`, one of which is on the tailnet, for `ttl`.
    pub(crate) async fn allow_tailnet(
        &self,
        (src, dst, proto, port): (Ipv6Addr, Ipv6Addr, Proto, u16),
        ttl: Duration,
    ) -> Result<()> {
        // Not while the ruleset is being replaced.
        let _state = self.state.lock().await;
        let mut batch = Batch::new();
        let element = Element::new(flow(src, dst, proto, port)).expires_in(ttl);
        ownlab_nft::put_elements(&mut batch, Family::Inet, TABLE, CONNECTED_SET6, &[element]);
        self.apply_batch(batch)
            .await
            .context("allowing a connection with the tailnet")
    }

    /// Remember that `src` resolved `name` to `addrs` (with their TTLs),
    /// and allow it to reach them where its hostname rules allow `name`,
    /// until they expire.
    pub async fn learn_egress(
        &self,
        src: Ipv4Addr,
        name: &str,
        addrs: &[(IpAddr, u32)],
    ) -> Result<()> {
        let mut state = self.state.lock().await;
        let State { policy, learned } = &mut *state;
        let now = Instant::now();
        let project = self.owners.of(src.into());
        let own = |ip: Ipv4Addr| ip == src || self.owners.of(ip.into()) == project;
        let max = (MAX_PROJECT_LEARNED, MAX_LEARNED);
        let public = learn(learned, (src, name), addrs, now, own, max);
        if public.is_empty() || policy.ports(src, name).next().is_none() {
            return Ok(());
        }
        // With what other names allow at the same addresses, whose time may
        // be longer.
        let (v4, v6) = policy.learned_flows(
            learned
                .iter()
                .filter(|((s, dst, _), _)| *s == src && public.iter().any(|(a, _)| a == dst)),
            now,
        );
        let mut batch = Batch::new();
        for (set, elements) in [(LEARNED_SET, v4), (LEARNED_SET6, v6)] {
            ownlab_nft::put_elements(&mut batch, Family::Inet, TABLE, set, &elements);
        }
        if batch.is_empty() {
            return Ok(());
        }
        self.apply_batch(batch)
            .await
            .context("learning egress addresses")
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
                project: "default".into(),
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

    /// Against the model in `proofs/Ownlab/Learned.lean`.
    #[test]
    fn learned_addresses_match_the_model() {
        let start = Instant::now();
        let at = |ms: &str| start + Duration::from_millis(ms.parse().unwrap());
        let (mut learned, mut max) = (Learned::new(), (0, 0));
        for line in include_str!("../testdata/learned.txt").lines().skip(2) {
            let (input, expected) = line.split_once(" =").unwrap();
            let input: Vec<&str> = input.split_whitespace().collect();
            match (input[0], &input[1..]) {
                ("limit", [own, all]) => {
                    learned.clear();
                    max = (own.parse().unwrap(), all.parse().unwrap());
                }
                ("learn", [now, src, name, own, addrs @ ..]) => {
                    let own: Vec<Ipv4Addr> = own.split(',').map(ip).collect();
                    let addrs = addrs.iter().map(|a| {
                        let (dst, ttl) = a.split_once(',').unwrap();
                        (dst.parse().unwrap(), ttl.parse().unwrap())
                    });
                    let addrs: Vec<_> = addrs.collect();
                    let own = |ip| own.contains(&ip);
                    learn(&mut learned, (ip(src), name), &addrs, at(now), own, max);
                }
                ("forget", [now, srcs @ ..]) => {
                    let endpoints = srcs.iter().map(|s| Endpoint {
                        tap: String::new(),
                        ip: ip(s),
                        ip6: None,
                        project: "".into(),
                    });
                    forget(&mut learned, &endpoints.collect::<Vec<_>>(), at(now));
                }
                _ => unreachable!("{line}"),
            }
            let expected = expected.split_whitespace().map(|e| {
                let [src, dst, name, until] = *e.split(',').collect::<Vec<_>>() else {
                    unreachable!("{line}")
                };
                ((ip(src), dst.parse().unwrap(), name.into()), at(until))
            });
            assert_eq!(learned, expected.collect(), "{line}");
        }
    }

    #[test]
    fn learned_addresses_follow_the_hostname_rules() {
        let now = Instant::now();
        let src = ip("10.80.0.4");
        let learned = |name: &str, secs| {
            let dst = "172.67.216.170".parse().unwrap();
            Learned::from([((src, dst, name.into()), now + Duration::from_secs(secs))])
        };
        let p = Policy {
            hosts: vec![
                (src, "*.example.com".into(), Proto::Tcp, 443),
                (src, "www.example.com".into(), Proto::Udp, 443),
                (ip("10.80.0.9"), "example.org".into(), Proto::Tcp, 443),
            ],
            ..Policy::default()
        };
        assert_eq!(
            p.ports(src, "www.example.com").collect::<Vec<_>>(),
            [(Proto::Tcp, 443), (Proto::Udp, 443)]
        );
        // Another name, or another instance's rule, allows nothing.
        assert_eq!(p.ports(src, "example.org").count(), 0);
        assert_eq!(Policy::default().ports(src, "www.example.com").count(), 0);

        // Live answers a rule allows are in the rebuilt set; expired or
        // unmatched ones are not.
        let kept = p.build_with(&learned("www.example.com", 60), now);
        let expired = p.build_with(&learned("www.example.com", 0), now);
        let unmatched = p.build_with(&learned("example.org", 60), now);
        assert!(kept.len() > expired.len());
        assert_eq!(expired.len(), unmatched.len());
        assert_eq!(expired.len(), p.build().len());

        // An address two names share is allowed for the longer time.
        let mut both = learned("a.example.com", 60);
        both.extend(learned("b.example.com", 600));
        let (v4, _) = p.learned_flows(&both, now);
        let dst: Ipv4Addr = "172.67.216.170".parse().unwrap();
        let expected = Element::new(flow(src, dst, Proto::Tcp, 443));
        assert_eq!(v4, [expected.expires_in(Duration::from_secs(600))]);
    }

    #[test]
    fn tailnet_addresses() {
        assert!(crate::is_tailnet(ip("100.64.0.1")));
        assert!(crate::is_tailnet(ip("100.127.255.254")));
        assert!(!crate::is_tailnet(ip("100.128.0.1")));
        assert!(!crate::is_tailnet(ip("10.80.0.2")));
    }

    #[test]
    fn ranges_within_others_are_left_out() {
        let rule = |net: &str, port| (ip("10.80.0.2"), net.parse::<Ipv4Net>().unwrap(), port);
        let build = |rules: &[(Ipv4Addr, Ipv4Net, u16)]| {
            let egress = rules.iter().map(|&(a, n, port)| (a, n, Proto::Tcp, port));
            let policy = Policy {
                egress: egress.collect(),
                ..Policy::default()
            };
            policy.build().encode()
        };
        // Whichever comes first, and however it is written.
        for rules in [
            ["1.0.0.0/8", "1.2.0.0/16"],
            ["1.2.0.0/16", "1.0.0.0/8"],
            ["1.2.3.4/8", "1.2.3.4/16"],
            ["1.0.0.0/8", "1.2.3.4/8"],
        ] {
            assert_eq!(
                build(&rules.map(|net| rule(net, 443))),
                build(&[rule("1.0.0.0/8", 443)]),
                "{rules:?}"
            );
        }
        // On another port it isn't within anything.
        let both = build(&[rule("1.0.0.0/8", 443), rule("1.2.0.0/16", 80)]);
        assert_ne!(both, build(&[rule("1.0.0.0/8", 443)]));
    }

    /// The netlink messages, byte for byte, against the model in
    /// `proofs/Ownlab/{Firewall,Wire}.lean`: what is proven of the model's
    /// ruleset holds for the one built here.
    #[test]
    fn rulesets_match_the_model() {
        fn p<T: std::str::FromStr<Err: std::fmt::Debug>>(word: &str) -> T {
            word.parse().unwrap()
        }
        let proto = |word: &str| match word {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            _ => unreachable!("{word}"),
        };
        // FNV-1a.
        let hash = |bytes: &[u8]| {
            bytes.iter().fold(0x811c_9dc5_u32, |h, &b| {
                (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
            })
        };
        let now = Instant::now();
        let (mut policy, mut learned) = (Policy::default(), Learned::new());
        let (mut case, mut cases) = ("", 0);
        for line in include_str!("../testdata/firewall.txt").lines().skip(2) {
            let words: Vec<&str> = line.split_whitespace().collect();
            let rule = &mut policy;
            match words[..] {
                ["case", _] => case = line,
                ["endpoint", tap, ip, ip6] => rule.endpoints.push(Endpoint {
                    tap: tap.into(),
                    ip: p(ip),
                    ip6: (ip6 != "-").then(|| p(ip6)),
                    project: "".into(),
                }),
                ["allow", a, b, l4, port] => {
                    rule.allow.push((p(a), p(b), proto(l4), p(port)));
                }
                ["allow_any", a, b] => rule.allow_any.push((p(a), p(b))),
                ["egress", a, net, l4, port] => {
                    rule.egress.push((p(a), p(net), proto(l4), p(port)));
                }
                ["egress_any", a, l4, port] => {
                    rule.egress_any.push((p(a), proto(l4), p(port)));
                }
                ["egress6", a, net, l4, port] => {
                    rule.egress6.push((p(a), p(net), proto(l4), p(port)));
                }
                ["egress_any6", a, l4, port] => {
                    rule.egress_any6.push((p(a), proto(l4), p(port)));
                }
                ["host", a, pattern, l4, port] => {
                    rule.hosts.push((p(a), p(pattern), proto(l4), p(port)));
                }
                ["s3_client", a] => rule.s3_clients.push(p(a)),
                ["tailnet", a] => rule.tailnet.push(p(a)),
                ["learned", a, ip, name, ms] => {
                    let until = now + Duration::from_millis(p(ms));
                    learned.insert((p(a), p(ip), p(name)), until);
                }
                ["messages", ref expected @ ..] => {
                    let wire = policy.build_with(&learned, now).encode();
                    let mut rest = &wire[..];
                    let mut got = Vec::new();
                    while let Some(len) = rest.first_chunk() {
                        let (message, after) = rest.split_at(u32::from_ne_bytes(*len) as usize);
                        got.push(format!("{:x}", hash(message)));
                        rest = after;
                    }
                    // Between the markers that begin and end a batch.
                    let got = &got[1..got.len() - 1];
                    assert_eq!(got.len(), expected.len(), "{case}: {policy:#?}");
                    let differs = got.iter().zip(expected).position(|(a, b)| a != b);
                    assert_eq!(differs, None, "{case}, message: {policy:#?}");
                    policy = Policy::default();
                    learned.clear();
                    cases += 1;
                }
                _ => unreachable!("{line}"),
            }
        }
        assert_eq!(cases, 40);
    }
}
