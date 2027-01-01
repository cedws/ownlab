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
//! - east-west traffic is dropped unless the project's policy permits it
//!   (on a port, or on any);
//! - egress to the uplink is dropped unless an egress rule matches; hostname
//!   rules are resolved by [`dns`], which adds the answers to a timed set.
//!   Rules for any destination (`*`) or a range that includes them never
//!   cover [`NON_PUBLIC`] addresses (the host's LAN, its tailnet, ...): only
//!   a rule for a range inside one of them reaches it ([`public_part`]);
//! - the metadata service, DNS, and (for grant holders) S3 are reachable.
//!
//! **DNS** ([`dns`]): answers `*.ownlab.internal` from daemon state and
//! forwards other queries upstream only for instances with egress rules, so
//! a workload without egress can't even use DNS to exfiltrate data.

pub mod dns;
pub mod egress;
pub mod firewall;
pub mod ipam;
pub mod limit;
pub mod links;
pub mod ns;
pub mod relay;
pub mod tailnet;
pub mod uplink;

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};

/// Instances' IPv6 gateway: every TAP's link-local address. Instances
/// have a /128 each and route everything IPv6 through it.
pub const GATEWAY6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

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
/// A second address on [`UPLINK`], never used as a source: tailscaled
/// treats a namespace whose only address is link-local as offline and
/// won't connect. RFC 7600's IPv4 dummy address, which is for hosts that
/// have no other.
pub const UPLINK_DUMMY_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 8);
/// The relay's address on the link: the namespace's default gateway.
pub const RELAY_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 2);
/// The IPv6 addresses of the two ends of the link (a /126 of unique local
/// space nothing else uses), for IPv6 egress when the host has it.
pub const UPLINK_IP6: Ipv6Addr = Ipv6Addr::new(0xfd6f, 0x776e, 0x6c61, 0x6200, 0, 0, 0, 1);
pub const RELAY_IP6: Ipv6Addr = Ipv6Addr::new(0xfd6f, 0x776e, 0x6c61, 0x6200, 0, 0, 0, 2);
/// tailscaled's TUN device inside the namespace (when Tailscale is enabled).
pub const TAILNET_IF: &str = "tailscale0";
/// Tailscale's IPv4 address range (CGNAT space).
pub const TAILNET_V4: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 0);
pub const TAILNET_V4_PREFIX: u8 = 10;

/// Tailscale's service address (Magic DNS, the local web client) on the
/// host's own tailscaled: a service of the host, never reachable.
pub const TAILSCALE_SERVICE_IP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// Address ranges that aren't the public internet: private networks (the
/// host's LAN), shared address space (tailnets, carrier NAT), loopback,
/// link-local, benchmarking, multicast, and reserved space. Egress to
/// "anywhere" excludes them.
pub const NON_PUBLIC: &[Ipv4Net] = &[
    net(0, 0, 0, 0, 8),
    net(10, 0, 0, 0, 8),
    net(100, 64, 0, 0, 10),
    net(127, 0, 0, 0, 8),
    net(169, 254, 0, 0, 16),
    net(172, 16, 0, 0, 12),
    net(192, 0, 0, 0, 24),
    net(192, 168, 0, 0, 16),
    net(198, 18, 0, 0, 15),
    net(224, 0, 0, 0, 4),
    net(240, 0, 0, 0, 4),
];

/// [`NON_PUBLIC`] for IPv6: unspecified, loopback, IPv4-mapped, discard,
/// documentation, 6to4 (which embeds IPv4 addresses), unique local (the
/// host's LAN, its tailnet, ownlab's own prefix), link-local, site-local,
/// and multicast.
pub const NON_PUBLIC6: &[Ipv6Net] = &[
    net6([0, 0, 0, 0, 0, 0, 0, 0], 128),
    net6([0, 0, 0, 0, 0, 0, 0, 1], 128),
    net6([0, 0, 0, 0, 0, 0xffff, 0, 0], 96),
    net6([0x100, 0, 0, 0, 0, 0, 0, 0], 64),
    net6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32),
    net6([0x2002, 0, 0, 0, 0, 0, 0, 0], 16),
    net6([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
    net6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
    net6([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10),
    net6([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
];

const fn net6(s: [u16; 8], prefix: u8) -> Ipv6Net {
    let ip = Ipv6Addr::new(s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]);
    match Ipv6Net::new(ip, prefix) {
        Ok(range) => range,
        Err(_) => panic!("invalid prefix"),
    }
}

/// [`public_part`] for IPv6, with [`NON_PUBLIC6`].
pub fn public_part6(range: Ipv6Net) -> Vec<Ipv6Net> {
    if NON_PUBLIC6.iter().any(|n| n.contains(&range)) {
        return vec![range];
    }
    let mut out = Vec::new();
    let mut todo = vec![range];
    while let Some(r) = todo.pop() {
        if NON_PUBLIC6.iter().any(|n| n.contains(&r)) {
            continue;
        }
        if NON_PUBLIC6.iter().any(|n| r.contains(n)) {
            todo.extend(r.subnets(r.prefix_len() + 1).expect("prefix < 128"));
        } else {
            out.push(r);
        }
    }
    out.sort();
    out
}

/// Is `ip` a public address (outside [`NON_PUBLIC`] and [`NON_PUBLIC6`])?
pub fn is_public(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => !NON_PUBLIC.iter().any(|n| n.contains(&ip)),
        std::net::IpAddr::V6(ip) => !NON_PUBLIC6.iter().any(|n| n.contains(&ip)),
    }
}

const fn net(o1: u8, o2: u8, o3: u8, o4: u8, prefix: u8) -> Ipv4Net {
    match Ipv4Net::new(Ipv4Addr::new(o1, o2, o3, o4), prefix) {
        Ok(range) => range,
        Err(_) => panic!("invalid prefix"),
    }
}

/// The part of an egress rule's range it may reach. A range inside a
/// [`NON_PUBLIC`] one was asked for explicitly and is kept whole; any other
/// range loses its non-public parts, so `0.0.0.0/0` means the internet,
/// not the host's LAN or tailnet.
pub fn public_part(range: Ipv4Net) -> Vec<Ipv4Net> {
    if NON_PUBLIC.iter().any(|n| n.contains(&range)) {
        return vec![range];
    }
    let mut out = Vec::new();
    let mut todo = vec![range];
    while let Some(r) = todo.pop() {
        if NON_PUBLIC.iter().any(|n| n.contains(&r)) {
            continue;
        }
        if NON_PUBLIC.iter().any(|n| r.contains(n)) {
            // Split until no part contains a non-public range.
            todo.extend(r.subnets(r.prefix_len() + 1).expect("prefix < 32"));
        } else {
            out.push(r);
        }
    }
    out.sort();
    out
}

/// Does an egress hostname rule's `pattern` match `name` (lowercase, no
/// trailing dot)? `*.example.com` matches subdomains, not the domain itself.
pub fn host_matches(pattern: &str, name: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(suffix) => name
            .strip_suffix(suffix)
            .is_some_and(|rest| rest.ends_with('.')),
        None => pattern == name,
    }
}

/// Is `ip` a Tailscale node address?
pub fn is_tailnet(ip: Ipv4Addr) -> bool {
    u32::from(ip) >> (32 - TAILNET_V4_PREFIX) == u32::from(TAILNET_V4) >> (32 - TAILNET_V4_PREFIX)
}
/// Prefix of instance TAP device names.
pub const TAP_PREFIX: &str = "ti";

/// Proofs about the code itself, by Kani (see `proofs/README.md`).
#[cfg(kani)]
mod verified {
    use super::*;

    /// Of every address, [`is_tailnet`] is being in 100.64.0.0/10.
    #[kani::proof]
    fn tailnet_addresses() {
        let ip: u32 = kani::any();
        assert!(is_tailnet(ip.into()) == (0x6440_0000..0x6480_0000).contains(&ip));
    }

    /// No private, shared, loopback, link-local or multicast address counts
    /// as public.
    #[kani::proof]
    #[kani::unwind(12)]
    fn public_addresses() {
        let ip = Ipv4Addr::from(kani::any::<u32>());
        let public = is_public(ip.into());
        let inside = ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_unspecified()
            || is_tailnet(ip);
        assert!(!(public && inside));
    }

    /// The same of IPv6 addresses.
    #[kani::proof]
    #[kani::unwind(17)]
    fn public_addresses6() {
        let ip = Ipv6Addr::from(kani::any::<u128>());
        let public = is_public(ip.into());
        let inside = ip.is_unique_local()
            || ip.is_loopback()
            || ip.is_unicast_link_local()
            || ip.is_multicast()
            || ip.is_unspecified()
            || ip.to_ipv4_mapped().is_some();
        assert!(!(public && inside));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    #[test]
    fn host_patterns() {
        assert!(host_matches("api.stripe.com", "api.stripe.com"));
        assert!(!host_matches("api.stripe.com", "evil.api.stripe.com"));
        assert!(host_matches(
            "*.amazonaws.com",
            "s3.eu-west-1.amazonaws.com"
        ));
        assert!(!host_matches("*.amazonaws.com", "amazonaws.com"));
        assert!(!host_matches("*.amazonaws.com", "notamazonaws.com"));
    }

    #[test]
    fn public_part_of_everything_excludes_non_public_ranges() {
        let parts = public_part(n("0.0.0.0/0"));
        let covers = |ip: &str| {
            parts
                .iter()
                .any(|p| p.contains(&ip.parse::<Ipv4Addr>().unwrap()))
        };
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "100.128.0.1",
            "172.32.0.1",
            "223.255.255.254",
        ] {
            assert!(covers(public), "{public}");
        }
        for private in [
            "10.1.2.3",
            "192.168.64.1",
            "172.16.0.1",
            "100.100.100.100",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.0.53",
            "0.1.2.3",
            "255.255.255.255",
            "224.0.0.1",
        ] {
            assert!(!covers(private), "{private}");
        }
        // Disjoint and reasonably few.
        for (i, a) in parts.iter().enumerate() {
            for b in &parts[i + 1..] {
                assert!(!a.contains(b) && !b.contains(a));
            }
        }
        assert!(parts.len() < 100, "{}", parts.len());
    }

    #[test]
    fn public_part6_of_everything_excludes_non_public_ranges() {
        let parts = public_part6("::/0".parse().unwrap());
        let covers = |ip: &str| {
            parts
                .iter()
                .any(|p| p.contains(&ip.parse::<Ipv6Addr>().unwrap()))
        };
        for public in [
            "2606:4700::1111",
            "2a00:1450:4009::200e",
            "2001:4860:4860::8888",
        ] {
            assert!(covers(public), "{public}");
        }
        for private in [
            "::1",
            "::",
            "::ffff:10.0.0.1",
            "fd7a:115c:a1e0::1",
            "fd12:3456:789a:1::2",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2002:c0a8:101::1",
        ] {
            assert!(!covers(private), "{private}");
        }
        assert!(parts.len() < 300, "{}", parts.len());
        let ula: Ipv6Net = "fd12:3456:789a::/48".parse().unwrap();
        assert_eq!(public_part6(ula), vec![ula]);
    }

    #[test]
    fn explicit_non_public_ranges_are_kept() {
        assert_eq!(
            public_part(n("192.168.64.0/24")),
            vec![n("192.168.64.0/24")]
        );
        assert_eq!(public_part(n("100.64.0.0/10")), vec![n("100.64.0.0/10")]);
        assert_eq!(public_part(n("1.2.3.0/24")), vec![n("1.2.3.0/24")]);
        // A range that merely includes one loses it.
        let p = public_part(n("100.0.0.0/8"));
        assert!(!p.iter().any(|r| r.contains(&n("100.64.0.0/10"))));
        assert!(
            p.iter()
                .any(|r| r.contains(&"100.1.2.3".parse::<Ipv4Addr>().unwrap()))
        );
    }

    /// Against the model in `proofs/Ownlab/{Cidr,Ipam,Firewall}.lean`.
    #[test]
    fn addresses_match_the_model() {
        fn all<T: std::str::FromStr<Err: std::fmt::Debug>>(words: &[&str]) -> Vec<T> {
            words.iter().map(|w| w.parse().unwrap()).collect()
        }
        fn one<T: std::str::FromStr<Err: std::fmt::Debug>>(word: &str) -> Option<T> {
            (word != "-").then(|| word.parse().unwrap())
        }
        let text = |w: &'static str| if w == "-" { "" } else { w };
        for line in include_str!("../testdata/net.txt").lines().skip(2) {
            let (input, expected) = line.split_once(" =").unwrap();
            let expected: Vec<&str> = expected.split_whitespace().collect();
            let input: Vec<&str> = input.split_whitespace().collect();
            match (input[0], &input[1..]) {
                ("public_part", [range]) => {
                    assert_eq!(public_part(n(range)), all(&expected), "{line}");
                }
                ("public_part6", [range]) => {
                    let got = public_part6(range.parse().unwrap());
                    assert_eq!(got, all(&expected), "{line}");
                }
                ("host_matches", [pattern, name]) => {
                    let got = host_matches(text(pattern), text(name));
                    assert_eq!(got.to_string(), expected[0], "{line}");
                }
                ("allocate", [net, used @ ..]) => {
                    let got = ipam::allocate(n(net), &all(used).into_iter().collect()).ok();
                    assert_eq!(got, one(expected[0]), "{line}");
                }
                ("capacity", [net]) => {
                    assert_eq!(ipam::capacity(n(net)).to_string(), expected[0], "{line}");
                }
                ("allocate_subnet", taken) => {
                    let got = ipam::allocate_subnet(&all(taken)).ok();
                    assert_eq!(got, one(expected[0]), "{line}");
                }
                ("allocate_subnet6", [prefix, taken @ ..]) => {
                    let got = ipam::allocate_subnet6(prefix.parse().unwrap(), &all(taken));
                    assert_eq!(got.ok(), one(expected[0]), "{line}");
                }
                ("is_public", [ip]) => {
                    let got = is_public(ip.parse().unwrap());
                    assert_eq!(got.to_string(), expected[0], "{line}");
                }
                ("used", [net, net6, live @ ..]) => {
                    let live = live.iter().map(|a| {
                        let (ip, ip6) = a.split_once('/').unwrap();
                        (ip.parse().unwrap(), one(ip6))
                    });
                    let got = ipam::used(n(net), one(net6), live);
                    assert_eq!(got, all(&expected).into_iter().collect(), "{line}");
                }
                ("address6", [net6, net, ip]) => {
                    let got = ipam::address6(net6.parse().unwrap(), n(net), ip.parse().unwrap());
                    assert_eq!(Some(got), one(expected[0]), "{line}");
                }
                _ => unreachable!("{line}"),
            }
        }
    }
}
