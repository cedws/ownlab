//! IP address management.
//!
//! Each network has an IPv4 subnet. `.1` is the gateway (assigned to every
//! TAP on the network); instances get addresses from `.2` upward. IPv4 is
//! for reaching the internet only.
//!
//! Each network also has an IPv6 /64 out of the host's prefix (a /48 by
//! default), which instances use for everything else: each other, the
//! tailnet, and internal names. An instance's IPv6 address has the same
//! host part as its IPv4 one (`10.80.3.2` in `10.80.3.0/24` is `<net>::2`).
//! The host advertises its whole prefix to the tailnet once.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail};
use ipnet::{Ipv4Net, Ipv6Net};

/// Pool from which subnets are carved for networks that don't specify one.
pub const DEFAULT_POOL: &str = "10.80.0.0/12";

/// The gateway address of a subnet.
pub fn gateway(subnet: Ipv4Net) -> Ipv4Addr {
    subnet.hosts().next().unwrap_or(subnet.network())
}

/// How many instances `subnet` has addresses for: its hosts but the
/// gateway.
pub fn capacity(subnet: Ipv4Net) -> u64 {
    let hosts = match subnet.prefix_len() {
        32 => 1,
        31 => 2,
        p => (1u64 << (32 - p)) - 2,
    };
    hosts - 1
}

/// Pick the first free address in `subnet` (skipping the gateway).
pub fn allocate(subnet: Ipv4Net, used: &BTreeSet<Ipv4Addr>) -> Result<Ipv4Addr> {
    let gw = gateway(subnet);
    for host in subnet.hosts() {
        if host != gw && !used.contains(&host) {
            return Ok(host);
        }
    }
    bail!("network {subnet} has no free addresses")
}

/// The addresses that aren't free in `subnet`: those of `live` instances,
/// and those that would make for the IPv6 address of one. The IPv6 subnet
/// may have been another network's, whose instances are still stopping.
pub fn used(
    subnet: Ipv4Net,
    subnet6: Option<Ipv6Net>,
    live: impl IntoIterator<Item = (Ipv4Addr, Option<Ipv6Addr>)>,
) -> BTreeSet<Ipv4Addr> {
    let mut out = BTreeSet::new();
    for (ip, ip6) in live {
        out.insert(ip);
        if let (Some(net), Some(ip6)) = (subnet6, ip6)
            && net.contains(&ip6)
            && let Ok(host) = u32::try_from(u128::from(ip6) - u128::from(net.network()))
            && let Some(ip) = u32::from(subnet.network()).checked_add(host)
        {
            out.insert(ip.into());
        }
    }
    out
}

/// Pick a free /24 from [`DEFAULT_POOL`] that doesn't overlap `taken`.
pub fn allocate_subnet(taken: &[Ipv4Net]) -> Result<Ipv4Net> {
    let pool: Ipv4Net = DEFAULT_POOL.parse().expect("valid pool");
    for candidate in pool.subnets(24)? {
        if !taken
            .iter()
            .any(|t| t.contains(&candidate.network()) || candidate.contains(&t.network()))
        {
            return Ok(candidate);
        }
    }
    bail!("no free subnet left in {DEFAULT_POOL}")
}

/// A unique local prefix (RFC 4193): `fd` and 40 random bits, a /48.
pub fn ula_prefix(random: [u8; 5]) -> Ipv6Net {
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1..6].copy_from_slice(&random);
    Ipv6Net::new(Ipv6Addr::from(octets), 48).expect("valid prefix")
}

/// Pick a free /64 of `prefix` (never its first, which stays the host's).
pub fn allocate_subnet6(prefix: Ipv6Net, taken: &[Ipv6Net]) -> Result<Ipv6Net> {
    if prefix.prefix_len() > 63 {
        bail!("IPv6 prefix {prefix} is too small: it needs room for /64s");
    }
    for candidate in prefix.subnets(64)?.skip(1) {
        if !taken
            .iter()
            .any(|t| t.contains(&candidate) || candidate.contains(t))
        {
            return Ok(candidate);
        }
    }
    bail!("no free /64 left in {prefix}")
}

/// The IPv6 address of the instance at `ip` in `subnet`: the same host
/// part, in `subnet6`.
pub fn address6(subnet6: Ipv6Net, subnet: Ipv4Net, ip: Ipv4Addr) -> Ipv6Addr {
    let host = u32::from(ip) - u32::from(subnet.network());
    Ipv6Addr::from(u128::from(subnet6.network()) | u128::from(host))
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`).
#[cfg(kani)]
mod verified {
    use super::*;

    fn subnet() -> Ipv4Net {
        let prefix: u8 = kani::any();
        kani::assume(prefix <= 32);
        Ipv4Net::new(kani::any::<u32>().into(), prefix).expect("a prefix")
    }

    /// Of every subnet, the gateway is in it.
    #[kani::proof]
    fn gateway_is_inside() {
        let subnet = subnet();
        assert!(subnet.contains(&gateway(subnet)));
    }

    /// Of every subnet, what it has room for is counted without overflow.
    #[kani::proof]
    fn capacity_is_counted() {
        let subnet = subnet();
        assert!(capacity(subnet) < 1 << (32 - subnet.prefix_len()));
    }

    /// Two addresses in a network never share an IPv6 address, and it is in
    /// the network's IPv6 subnet.
    #[kani::proof]
    fn addresses6_differ() {
        let subnet = subnet();
        let net6 = Ipv6Net::new(kani::any::<u128>().into(), 64).expect("a prefix");
        let (a, b): (Ipv4Addr, Ipv4Addr) = (kani::any::<u32>().into(), kani::any::<u32>().into());
        kani::assume(subnet.contains(&a) && subnet.contains(&b));
        let (a6, b6) = (address6(net6, subnet, a), address6(net6, subnet, b));
        assert!(net6.contains(&a6));
        assert!((u128::from(a6) == u128::from(b6)) == (u32::from(a) == u32::from(b)));
    }

    /// Of every random number, the prefix is a /48 of `fd00::/8` with it in.
    #[kani::proof]
    #[kani::unwind(7)]
    fn prefixes_are_local() {
        let random: [u8; 5] = kani::any();
        let net = ula_prefix(random);
        assert!(net.prefix_len() == 48);
        let octets = net.network().octets();
        assert!(octets[0] == 0xfd && octets[1..6] == random);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_after_gateway() {
        let net: Ipv4Net = "10.80.0.0/24".parse().unwrap();
        assert_eq!(gateway(net), Ipv4Addr::new(10, 80, 0, 1));
        let mut used = BTreeSet::new();
        let a = allocate(net, &used).unwrap();
        assert_eq!(a, Ipv4Addr::new(10, 80, 0, 2));
        used.insert(a);
        assert_eq!(allocate(net, &used).unwrap(), Ipv4Addr::new(10, 80, 0, 3));
    }

    #[test]
    fn capacity_counts_allocatable_addresses() {
        for net in [
            "10.80.0.0/24",
            "10.80.0.0/29",
            "10.80.0.0/30",
            "10.80.0.0/31",
            "10.80.0.0/32",
        ] {
            let net: Ipv4Net = net.parse().unwrap();
            let mut used = BTreeSet::new();
            while let Ok(a) = allocate(net, &used) {
                used.insert(a);
            }
            assert_eq!(capacity(net), used.len() as u64, "{net}");
        }
    }

    #[test]
    fn ipv6_subnets_and_addresses() {
        let prefix = ula_prefix([0x12, 0x34, 0x56, 0x78, 0x9a]);
        assert_eq!(prefix.to_string(), "fd12:3456:789a::/48");
        let first = allocate_subnet6(prefix, &[]).unwrap();
        assert_eq!(first.to_string(), "fd12:3456:789a:1::/64");
        assert_eq!(
            allocate_subnet6(prefix, &[first]).unwrap().to_string(),
            "fd12:3456:789a:2::/64"
        );
        let v4: Ipv4Net = "10.80.3.0/24".parse().unwrap();
        assert_eq!(
            address6(first, v4, Ipv4Addr::new(10, 80, 3, 2)).to_string(),
            "fd12:3456:789a:1::2"
        );
    }

    #[test]
    fn subnets_avoid_overlap() {
        let taken = vec![
            "10.80.0.0/24".parse().unwrap(),
            "10.80.1.0/24".parse().unwrap(),
        ];
        assert_eq!(allocate_subnet(&taken).unwrap().to_string(), "10.80.2.0/24");
    }
}
