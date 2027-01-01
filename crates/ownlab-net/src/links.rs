//! Interfaces and routes inside the namespace, managed over rtnetlink.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd as _, OwnedFd};

use anyhow::{Context, Result};
use futures_util::TryStreamExt;
use rtnetlink::packet_route::link::{InfoData, InfoVeth, LinkAttribute};
use rtnetlink::packet_route::route::RouteMessage;
use rtnetlink::packet_route::rule::RuleAction;
use rtnetlink::{Handle, LinkMessageBuilder, LinkUnspec, LinkVeth, RouteMessageBuilder};
use sha2::{Digest, Sha256};

use crate::{GATEWAY6, METADATA_IP, S3_IP, TAP_PREFIX};

/// The netlink connection of the calling thread's network namespace.
#[derive(Debug, Clone)]
pub struct Links {
    handle: Handle,
}

/// The errno of a failed netlink request, if the kernel answered with one.
pub(crate) fn errno(e: &rtnetlink::Error) -> Option<i32> {
    match e {
        rtnetlink::Error::NetlinkError(m) => m.code.map(|c| -c.get()),
        _ => None,
    }
}

/// Treat `EEXIST` (the thing is already there) as success.
pub(crate) fn exists_ok(r: Result<(), rtnetlink::Error>) -> Result<(), rtnetlink::Error> {
    match r {
        Err(e) if errno(&e) == Some(libc::EEXIST) => Ok(()),
        r => r,
    }
}

/// Connect to the kernel's routing netlink in the namespace of the calling
/// thread; the socket stays in it whatever the thread does afterwards.
/// Must be called within a tokio runtime, which drives the connection.
pub(crate) fn connect() -> Result<Handle> {
    let (connection, handle, _) = rtnetlink::new_connection().context("opening rtnetlink")?;
    tokio::spawn(connection);
    Ok(handle)
}

impl Links {
    /// Connect in the current namespace. Must be called within a tokio
    /// runtime.
    pub fn new() -> Result<Self> {
        Ok(Self { handle: connect()? })
    }

    /// The index of the interface called `name`, if there is one.
    pub(crate) async fn index(&self, name: &str) -> Result<Option<u32>> {
        let mut links = self
            .handle
            .link()
            .get()
            .match_name(name.to_owned())
            .execute();
        match links.try_next().await {
            Ok(link) => Ok(link.map(|l| l.header.index)),
            Err(e) if errno(&e) == Some(libc::ENODEV) => Ok(None),
            Err(e) => Err(e).with_context(|| format!("looking up {name}")),
        }
    }

    pub(crate) async fn require(&self, name: &str) -> Result<u32> {
        self.index(name)
            .await?
            .with_context(|| format!("interface {name} does not exist"))
    }

    pub(crate) async fn up(&self, index: u32) -> Result<()> {
        self.handle
            .link()
            .set(LinkUnspec::new_with_index(index).up().build())
            .execute()
            .await
            .context("bringing a link up")
    }

    pub(crate) async fn add_address(&self, index: u32, ip: IpAddr, prefix: u8) -> Result<()> {
        self.handle
            .address()
            .add(index, ip, prefix)
            .execute()
            .await
            .with_context(|| format!("adding {ip}/{prefix}"))
    }

    pub(crate) async fn route_replace(&self, route: RouteMessage) -> Result<()> {
        self.handle
            .route()
            .add(route)
            .replace()
            .execute()
            .await
            .map_err(Into::into)
    }

    /// `ip rule add fwmark <mark> lookup <table>`, for IPv4 and IPv6.
    pub(crate) async fn add_fwmark_rule(&self, mark: u32, table: u32) -> Result<()> {
        self.handle
            .rule()
            .add()
            .v4()
            .fw_mark(mark)
            .table_id(table)
            .action(RuleAction::ToTable)
            .execute()
            .await?;
        self.handle
            .rule()
            .add()
            .v6()
            .fw_mark(mark)
            .table_id(table)
            .action(RuleAction::ToTable)
            .execute()
            .await
            .map_err(Into::into)
    }

    /// Route IPv6 to the internet through the egress relay, or stop (when
    /// the host has no IPv6 route out, so clients fail at once instead).
    pub async fn set_ipv6_egress(&self, on: bool) -> Result<()> {
        let index = self.require(crate::UPLINK).await?;
        let route = RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
            .gateway(crate::RELAY_IP6)
            .output_interface(index)
            .pref_source(crate::UPLINK_IP6)
            .build();
        if on {
            self.route_replace(route)
                .await
                .context("routing IPv6 through the relay")
        } else {
            match self.handle.route().del(route).execute().await {
                Err(e) if errno(&e) == Some(libc::ESRCH) => Ok(()),
                r => r.context("removing the IPv6 route through the relay"),
            }
        }
    }

    /// A veth pair: `name` here, `peer` in the network namespace of the
    /// process `peer_pid`.
    pub(crate) async fn create_veth(&self, name: &str, peer: &str, peer_pid: u32) -> Result<()> {
        let peer = LinkMessageBuilder::<LinkUnspec>::new()
            .name(peer.to_owned())
            .setns_by_pid(peer_pid)
            .build();
        let veth = LinkVeth::new(name, "")
            .set_info_data(InfoData::Veth(InfoVeth::Peer(peer)))
            .build();
        self.handle
            .link()
            .add(veth)
            .execute()
            .await
            .map_err(Into::into)
    }

    /// One-time namespace setup: loopback, service addresses, forwarding.
    pub async fn init(&self) -> Result<()> {
        let lo = self.require("lo").await?;
        self.up(lo).await?;
        for addr in [METADATA_IP, S3_IP] {
            exists_ok(
                self.handle
                    .address()
                    .add(lo, IpAddr::V4(addr), 32)
                    .execute()
                    .await,
            )
            .with_context(|| format!("adding {addr} to lo"))?;
        }
        sysctl("net/ipv4/ip_forward", "1")?;
        // Instances talk to each other and the tailnet over IPv6.
        sysctl("net/ipv6/conf/all/forwarding", "1")?;
        // Don't answer ARP for loopback service addresses on TAPs with the
        // wrong interface; proxy ARP is enabled per TAP instead.
        sysctl("net/ipv4/conf/all/rp_filter", "0")?;
        Ok(())
    }

    /// Create a TAP for an instance on one network: its IPv4 gateway (with
    /// proxy ARP for the rest of the subnet), and [`GATEWAY6`] if it has an
    /// IPv6 address. `multi_queue` must match what the VMM opens it with
    /// (see `ownlab_vmm::queue_pairs`).
    pub async fn create_tap(
        &self,
        tap: &str,
        multi_queue: bool,
        gateway: Ipv4Addr,
        instance_ip: Ipv4Addr,
        instance_ip6: Option<Ipv6Addr>,
    ) -> Result<()> {
        self.delete_tap(tap).await;
        create_persistent_tap(tap, multi_queue)?;
        let index = self.require(tap).await?;
        sysctl(&format!("net/ipv4/conf/{tap}/proxy_arp"), "1")?;
        if instance_ip6.is_some() {
            // The gateway address is the same on every TAP: no duplicate
            // address detection (which would also delay it by a second).
            sysctl(&format!("net/ipv6/conf/{tap}/accept_dad"), "0")?;
            sysctl(&format!("net/ipv6/conf/{tap}/disable_ipv6"), "0")?;
        } else {
            sysctl(&format!("net/ipv6/conf/{tap}/disable_ipv6"), "1").ok();
        }
        self.add_address(index, IpAddr::V4(gateway), 32)
            .await
            .with_context(|| format!("addressing {tap}"))?;
        if instance_ip6.is_some() {
            self.add_address(index, IpAddr::V6(GATEWAY6), 64)
                .await
                .with_context(|| format!("addressing {tap}"))?;
        }
        self.up(index).await?;
        let route = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(instance_ip, 32)
            .output_interface(index)
            .build();
        self.route_replace(route)
            .await
            .with_context(|| format!("routing {instance_ip} to {tap}"))?;
        if let Some(ip6) = instance_ip6 {
            let route = RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(ip6, 128)
                .output_interface(index)
                .build();
            self.route_replace(route)
                .await
                .with_context(|| format!("routing {ip6} to {tap}"))?;
        }
        Ok(())
    }

    pub async fn delete_tap(&self, tap: &str) {
        if let Ok(Some(index)) = self.index(tap).await {
            let _ = self.handle.link().del(index).execute().await;
        }
    }

    /// Delete every ownlab TAP (used at startup to clear leftovers).
    pub async fn delete_all_taps(&self) -> Result<()> {
        let mut links = self.handle.link().get().execute();
        let mut taps = Vec::new();
        while let Some(link) = links.try_next().await.context("listing links")? {
            let name = link.attributes.iter().find_map(|a| match a {
                LinkAttribute::IfName(n) => Some(n.as_str()),
                _ => None,
            });
            if name.is_some_and(|n| n.starts_with(TAP_PREFIX)) {
                taps.push(link.header.index);
            }
        }
        for index in taps {
            let _ = self.handle.link().del(index).execute().await;
        }
        Ok(())
    }
}

/// TAP name for an instance/network pair: short, stable, unique enough.
pub fn tap_name(instance: &str, network: &str) -> String {
    let h = Sha256::digest(format!("{instance}/{network}").as_bytes());
    format!("{TAP_PREFIX}{}", &hex::encode(h)[..12])
}

/// Locally administered unicast MAC derived from the instance and network.
pub fn mac_for(instance: &str, network: &str) -> String {
    let h = Sha256::digest(format!("mac/{instance}/{network}").as_bytes());
    format!(
        "06:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        h[0], h[1], h[2], h[3], h[4]
    )
}

/// Set a sysctl. Network ones apply to the calling thread's namespace.
pub(crate) fn sysctl(key: &str, value: &str) -> Result<()> {
    std::fs::write(format!("/proc/sys/{key}"), value)
        .map_err(|e| anyhow::anyhow!("sysctl {key}={value}: {e}"))
}

/// `struct ifreq` as `TUNSETIFF` reads it: the name and the flags.
#[repr(C)]
struct TunRequest {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    /// The rest of the union (`struct ifreq` is 40 bytes).
    pad: [u8; 22],
}

/// `_IOW('T', 202, int)` and `_IOW('T', 203, int)`.
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;

/// Create a TAP device that outlives the file descriptor that made it. The
/// kernel can't create TUN/TAP devices over rtnetlink, only through
/// `/dev/net/tun`. A multiqueue TAP can only be opened multiqueue, and
/// the other kind only single-queue.
fn create_persistent_tap(name: &str, multi_queue: bool) -> Result<()> {
    let tap = attach(name, multi_queue, 0)?;
    // SAFETY: TUNSETPERSIST takes an int argument.
    let persisted = unsafe { libc::ioctl(tap.as_raw_fd(), TUNSETPERSIST, 1 as libc::c_int) };
    if persisted < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("making TAP {name} persistent"));
    }
    Ok(())
}

/// Open a TAP that is there for a VMM in another network namespace: once for
/// each of its queue pairs, more than one only if it is multiqueue.
pub fn open_tap(name: &str, queue_pairs: u16) -> Result<Vec<OwnedFd>> {
    (0..queue_pairs)
        .map(|_| attach(name, queue_pairs > 1, libc::IFF_VNET_HDR))
        .collect()
}

/// A queue of the TAP `name`, which is made if there is none.
fn attach(name: &str, multi_queue: bool, flags: libc::c_int) -> Result<OwnedFd> {
    anyhow::ensure!(
        name.len() < libc::IFNAMSIZ && !name.contains('\0'),
        "bad interface name {name}"
    );
    let tun = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .context("opening /dev/net/tun")?;
    let mut flags = libc::IFF_TAP | libc::IFF_NO_PI | flags;
    if multi_queue {
        flags |= libc::IFF_MULTI_QUEUE;
    }
    let mut req = TunRequest {
        name: [0; libc::IFNAMSIZ],
        // All of them fit in the field's 16 bits.
        flags: libc::c_short::try_from(flags).expect("interface flags fit in a short"),
        pad: [0; 22],
    };
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: `req` is a valid `struct ifreq` for the duration of the call,
    // and the fd is open.
    let attached = unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETIFF, &raw mut req) };
    if attached < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("opening TAP {name}"));
    }
    Ok(tun.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_addresses_of_links() {
        // The kernel takes names of up to 15 bytes, and instances' are
        // longer than that.
        let tap = tap_name("a-very-long-name-of-a-workload-x7k2p", "default");
        assert!(tap.len() < libc::IFNAMSIZ && tap.starts_with(TAP_PREFIX));
        assert_ne!(
            tap,
            tap_name("a-very-long-name-of-a-workload-x7k2q", "default")
        );
        // Of one machine, and given out by nobody.
        let first = u8::from_str_radix(&mac_for("api-x7k2p", "default")[..2], 16).unwrap();
        assert_eq!(first & 0b11, 0b10);
    }
}
