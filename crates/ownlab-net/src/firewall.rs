//! The nftables ruleset.
//!
//! The daemon computes a [`Policy`] from desired state and running
//! instances; [`Firewall::apply`] builds it as typed `nf_tables` messages and
//! replaces ownlab's table in a single netlink transaction, so there is
//! never a moment with partial rules. DNS-learned egress addresses live in
//! a timed set that is updated incrementally ([`Firewall::learn_egress`]).

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ipnet::Ipv4Net;
use ownlab_nft::{
    BaseChain, Batch, CtState, Element, Family, Field, Hook, Interface, KeyType, L4Proto, Nft,
    Reject, Rule, Ruleset, SetSpec, Value, Verdict,
};

use crate::{METADATA_IP, NON_PUBLIC, S3_IP, TAILNET_IF, TAP_PREFIX, UPLINK};

/// ownlab's table, and the sets other code refers to by name.
const TABLE: &str = "ownlab";
const EGRESS_SET: &str = "egress4";
const LEARNED_SET: &str = "egress_dns4";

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
}

/// Everything the firewall needs to know.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub endpoints: Vec<Endpoint>,
    /// East-west: (src, dst, proto, port).
    pub allow: Vec<(Ipv4Addr, Ipv4Addr, Proto, u16)>,
    /// East-west on any port: (src, dst).
    pub allow_any: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// Egress to address ranges: (src, dst range, proto, port). Callers
    /// pass ranges through [`crate::public_part`].
    pub egress: Vec<(Ipv4Addr, Ipv4Net, Proto, u16)>,
    /// Egress to any public destination (never [`NON_PUBLIC`] ranges):
    /// (src, proto, port).
    pub egress_any: Vec<(Ipv4Addr, Proto, u16)>,
    /// Egress hostname rules: (src, pattern, proto, port). Their addresses
    /// are learned from DNS; these say which learned ones still hold when
    /// the ruleset is replaced.
    pub hosts: Vec<(Ipv4Addr, String, Proto, u16)>,
    /// Instances allowed to reach the S3 endpoint.
    pub s3_clients: Vec<Ipv4Addr>,
    /// Reachable from the tailnet: (instance address, proto, port).
    pub tailnet: Vec<(Ipv4Addr, Proto, u16)>,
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
const SERVICE_FIELDS: [Field; 3] = [Field::DestAddr, Field::L4Proto, Field::DestPort];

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

/// An external DNS answer an instance got: `name` was `dst` until `until`.
/// Kept whether or not a rule allowed it then, since the instance caches
/// the answer: a rule added later must allow the address it will use.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Learned {
    src: Ipv4Addr,
    name: String,
    dst: Ipv4Addr,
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
    fn learned_flows(
        &self,
        learned: &[Learned],
        now: Instant,
    ) -> std::collections::BTreeMap<(Ipv4Addr, Ipv4Addr, Proto, u16), Instant> {
        let mut flows = std::collections::BTreeMap::new();
        for l in learned.iter().filter(|l| l.until > now) {
            for (p, port) in l.ports(self) {
                let until = flows.entry((l.src, l.dst, p, port)).or_insert(l.until);
                *until = (*until).max(l.until);
            }
        }
        flows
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
        let allow4 = t.set(
            &SetSpec::new("allow4", &FLOW_KEY),
            &self
                .allow
                .iter()
                .map(|&(a, b, p, port)| Element::new(flow(a, b, p, port)))
                .collect::<Vec<_>>(),
        );
        let allow_any4 = t.set(
            &SetSpec::new("allow_any4", &[KeyType::Ipv4Addr, KeyType::Ipv4Addr]),
            &self
                .allow_any
                .iter()
                .map(|&(a, b)| Element::new(vec![ip(a), ip(b)]))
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
        let egress_dns4 = t.set(
            &SetSpec::new(LEARNED_SET, &FLOW_KEY).timeout(),
            &self
                .learned_flows(learned, now)
                .into_iter()
                .map(|((src, dst, p, port), until)| {
                    Element::new(flow(src, dst, p, port)).expires_in(until - now)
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
        let tailnet4 = t.set(
            &SetSpec::new("tailnet4", &SERVICE_KEY),
            &self
                .tailnet
                .iter()
                .map(|&(a, p, port)| Element::new(service(a, p, port)))
                .collect::<Vec<_>>(),
        );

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
        t.rule("prerouting", &rule().iif(taps).ipv6().drop());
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
                .lookup(&FLOW_FIELDS, &allow4, false)
                .accept(),
        );
        t.rule(
            "forward",
            &rule()
                .iif(taps)
                .oif(taps)
                .lookup(&[Field::SourceAddr, Field::DestAddr], &allow_any4, false)
                .accept(),
        );
        t.rule(
            "forward",
            &rule()
                .iif(ts)
                .oif(taps)
                .lookup(&SERVICE_FIELDS, &tailnet4, false)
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
fn public_addresses(addrs: &[(Ipv4Addr, u32)]) -> Vec<(Ipv4Addr, u32)> {
    addrs
        .iter()
        .filter(|(ip, _)| !crate::NON_PUBLIC.iter().any(|n| n.contains(ip)))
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
}

impl Firewall {
    /// Connect to `nf_tables` in the current network namespace.
    pub fn new() -> Result<Self> {
        Ok(Self {
            nft: Arc::new(Nft::new().context("connecting to nf_tables")?),
            learned: Arc::default(),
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
        addrs: &[(Ipv4Addr, u32)],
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
        let elements: Vec<Element> = public
            .iter()
            .flat_map(|&(addr, ttl)| {
                let ttl = learned_ttl(ttl);
                ports
                    .iter()
                    .map(move |&(p, port)| Element::new(flow(src, addr, p, port)).expires_in(ttl))
            })
            .collect();
        self.apply_batch(ownlab_nft::elements_batch(
            Family::Inet,
            TABLE,
            LEARNED_SET,
            &elements,
        ))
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
            }],
            allow: vec![(ip("10.80.0.2"), ip("10.80.0.3"), Proto::Tcp, 5432)],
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
    fn learned_addresses_follow_the_hostname_rules() {
        let now = Instant::now();
        let learned = |name: &str, secs| Learned {
            src: ip("10.80.0.4"),
            name: name.into(),
            dst: ip("172.67.216.170"),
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
