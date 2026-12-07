//! IP address management.
//!
//! Each network has an IPv4 subnet. `.1` is the gateway (assigned to every
//! TAP on the network); instances get addresses from `.2` upward.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use anyhow::{Result, bail};
use ipnet::Ipv4Net;

/// Pool from which subnets are carved for networks that don't specify one.
pub const DEFAULT_POOL: &str = "10.80.0.0/12";

/// The gateway address of a subnet.
pub fn gateway(subnet: Ipv4Net) -> Ipv4Addr {
    subnet.hosts().next().unwrap_or(subnet.network())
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
    fn subnets_avoid_overlap() {
        let taken = vec![
            "10.80.0.0/24".parse().unwrap(),
            "10.80.1.0/24".parse().unwrap(),
        ];
        assert_eq!(allocate_subnet(&taken).unwrap().to_string(), "10.80.2.0/24");
    }
}
