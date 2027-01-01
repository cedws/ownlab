//! Static interface configuration with classic `SIOC*` ioctls, so the
//! initramfs doesn't need `ip` or a netlink library.

use std::ffi::CString;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};

use anyhow::{Context, Result, bail};
use ownlab_api::guest::GuestInterface;
use rustix::net::{AddressFamily, SocketType};

use crate::log;

pub fn configure(interfaces: &[GuestInterface]) -> Result<()> {
    let sock =
        rustix::net::socket(AddressFamily::INET, SocketType::DGRAM, None).context("socket")?;

    set_up(&sock, "lo")?;

    for iface in interfaces {
        let name = interface_by_mac(&iface.mac)
            .with_context(|| format!("no interface with MAC {}", iface.mac))?;
        set_addr(&sock, &name, libc::SIOCSIFADDR, iface.address)?;
        set_addr(
            &sock,
            &name,
            libc::SIOCSIFNETMASK,
            prefix_to_mask(iface.prefix_len),
        )?;
        set_up(&sock, &name)?;
        if iface.default_route {
            add_default_route(&sock, &name, iface.gateway)?;
        }
        log!(
            "{name}: {}/{} gw {}",
            iface.address,
            iface.prefix_len,
            iface.gateway
        );
        if let Some(ip6) = iface.address6 {
            configure6(&name, ip6, iface.default_route)?;
            log!("{name}: {ip6}/128");
        }
    }
    Ok(())
}

/// Give interfaces the addresses (MAC included) of `new` instead of `old`'s.
pub fn readdress(old: &[GuestInterface], new: &[GuestInterface]) -> Result<()> {
    if old.len() != new.len() {
        bail!("{} interfaces instead of {}", new.len(), old.len());
    }
    let sock =
        rustix::net::socket(AddressFamily::INET, SocketType::DGRAM, None).context("socket")?;
    let names = old
        .iter()
        .map(|i| {
            interface_by_mac(&i.mac).with_context(|| format!("no interface with MAC {}", i.mac))
        })
        .collect::<Result<Vec<_>>>()?;
    for (name, iface) in names.iter().zip(new) {
        // Down, it loses its routes and IPv6 addresses. Setting an IPv4
        // address replaces the one it has.
        set_flags(&sock, name, |flags| flags & !up_flags())?;
        set_mac(&sock, name, &iface.mac)?;
    }
    configure(new)?;
    Ok(())
}

/// The gateway of every instance's IPv6 (the host side of its TAP).
const GATEWAY6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// `struct in6_rtmsg` (`linux/ipv6_route.h`); libc's has private fields.
#[repr(C)]
struct In6Rtmsg {
    dst: libc::in6_addr,
    src: libc::in6_addr,
    gateway: libc::in6_addr,
    kind: u32,
    dst_len: u16,
    src_len: u16,
    metric: u32,
    info: libc::c_ulong,
    flags: u32,
    ifindex: libc::c_int,
}

fn in6(a: Ipv6Addr) -> libc::in6_addr {
    libc::in6_addr {
        s6_addr: a.octets(),
    }
}

/// Give `name` the address `ip`/128 (no on-link prefix: everything goes
/// through the gateway), and the default IPv6 route if `default_route`.
fn configure6(name: &str, ip: Ipv6Addr, default_route: bool) -> Result<()> {
    // The address is the instance's alone; detecting duplicates would only
    // hold it back for a second.
    for key in ["accept_dad", "accept_ra", "autoconf"] {
        let _ = fs::write(format!("/proc/sys/net/ipv6/conf/{name}/{key}"), "0");
    }
    let sock =
        rustix::net::socket(AddressFamily::INET6, SocketType::DGRAM, None).context("socket")?;
    let cname = CString::new(name)?;
    // SAFETY: `cname` is a valid C string.
    let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if index == 0 {
        bail!("no interface {name}");
    }
    let index = libc::c_int::try_from(index).context("interface index")?;
    let mut req = libc::in6_ifreq {
        ifr6_addr: in6(ip),
        ifr6_prefixlen: 128,
        ifr6_ifindex: index,
    };
    ioctl(
        &sock,
        libc::SIOCSIFADDR,
        (&raw mut req).cast(),
        "setting IPv6 address",
    )?;
    if default_route {
        let mut rt = In6Rtmsg {
            dst: in6(Ipv6Addr::UNSPECIFIED),
            src: in6(Ipv6Addr::UNSPECIFIED),
            gateway: in6(GATEWAY6),
            kind: 0,
            dst_len: 0,
            src_len: 0,
            metric: 1,
            info: 0,
            flags: u32::from(libc::RTF_UP | libc::RTF_GATEWAY),
            ifindex: index,
        };
        ioctl(
            &sock,
            libc::SIOCADDRT,
            (&raw mut rt).cast(),
            "adding the IPv6 default route",
        )?;
    }
    Ok(())
}

fn interface_by_mac(mac: &str) -> Option<String> {
    let want = mac.to_ascii_lowercase();
    fs::read_dir("/sys/class/net")
        .ok()?
        .flatten()
        .find_map(|e| {
            let addr = fs::read_to_string(e.path().join("address")).ok()?;
            (addr.trim() == want).then(|| e.file_name().to_string_lossy().into_owned())
        })
}

fn prefix_to_mask(prefix: u8) -> Ipv4Addr {
    let bits = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    };
    Ipv4Addr::from(bits)
}

fn sockaddr_in(addr: Ipv4Addr) -> libc::sockaddr {
    let sin = libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).expect("AF_INET fits"),
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from(addr).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: sockaddr_in and sockaddr have the same size on Linux and
    // sockaddr is the generic view used by the ioctl ABI.
    unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sin) }
}

fn ifreq(name: &str) -> Result<libc::ifreq> {
    if name.len() >= libc::IFNAMSIZ {
        bail!("interface name too long: {name}");
    }
    // SAFETY: ifreq is plain old data; all-zero is a valid value.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = libc::c_char::from_ne_bytes([src]);
    }
    Ok(req)
}

fn ioctl(sock: &OwnedFd, request: libc::Ioctl, arg: *mut libc::c_void, what: &str) -> Result<()> {
    // SAFETY: `sock` is a valid socket and `arg` points to a properly
    // initialised struct of the type `request` expects (caller contract).
    let ret = unsafe { libc::ioctl(sock.as_raw_fd(), request, arg) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error()).context(what.to_owned());
    }
    Ok(())
}

fn set_addr(sock: &OwnedFd, name: &str, request: libc::Ioctl, addr: Ipv4Addr) -> Result<()> {
    let mut req = ifreq(name)?;
    req.ifr_ifru.ifru_addr = sockaddr_in(addr);
    ioctl(sock, request, (&raw mut req).cast(), "setting address")
}

fn up_flags() -> libc::c_short {
    libc::c_short::try_from(libc::IFF_UP | libc::IFF_RUNNING).expect("flags fit")
}

fn set_up(sock: &OwnedFd, name: &str) -> Result<()> {
    set_flags(sock, name, |flags| flags | up_flags())
}

fn set_flags(
    sock: &OwnedFd,
    name: &str,
    change: impl FnOnce(libc::c_short) -> libc::c_short,
) -> Result<()> {
    let mut req = ifreq(name)?;
    ioctl(
        sock,
        libc::SIOCGIFFLAGS,
        (&raw mut req).cast(),
        "SIOCGIFFLAGS",
    )?;
    // SAFETY: SIOCGIFFLAGS filled the flags member of the union.
    let flags = unsafe { req.ifr_ifru.ifru_flags };
    req.ifr_ifru.ifru_flags = change(flags);
    ioctl(
        sock,
        libc::SIOCSIFFLAGS,
        (&raw mut req).cast(),
        "SIOCSIFFLAGS",
    )
}

fn set_mac(sock: &OwnedFd, name: &str, mac: &str) -> Result<()> {
    let octets = parse_mac(mac).with_context(|| format!("bad MAC address {mac}"))?;
    // SAFETY: sockaddr is plain old data; all-zero is a valid value.
    let mut addr: libc::sockaddr = unsafe { std::mem::zeroed() };
    addr.sa_family = libc::ARPHRD_ETHER;
    for (to, from) in addr.sa_data.iter_mut().zip(octets) {
        *to = libc::c_char::from_ne_bytes([from]);
    }
    let mut req = ifreq(name)?;
    req.ifr_ifru.ifru_hwaddr = addr;
    ioctl(
        sock,
        libc::SIOCSIFHWADDR,
        (&raw mut req).cast(),
        "setting the MAC address",
    )
}

fn parse_mac(mac: &str) -> Option<[u8; 6]> {
    let octets: Vec<u8> = mac
        .split(':')
        .map(|o| u8::from_str_radix(o, 16).ok())
        .collect::<Option<_>>()?;
    octets.try_into().ok()
}

fn add_default_route(sock: &OwnedFd, dev: &str, gateway: Ipv4Addr) -> Result<()> {
    let dev = CString::new(dev)?;
    // SAFETY: rtentry is plain old data; all-zero is a valid value.
    let mut rt: libc::rtentry = unsafe { std::mem::zeroed() };
    rt.rt_dst = sockaddr_in(Ipv4Addr::UNSPECIFIED);
    rt.rt_genmask = sockaddr_in(Ipv4Addr::UNSPECIFIED);
    rt.rt_gateway = sockaddr_in(gateway);
    rt.rt_flags = libc::c_ushort::try_from(libc::RTF_UP | libc::RTF_GATEWAY).expect("flags fit");
    // The kernel only reads the name during the ioctl; `dev` outlives it.
    rt.rt_dev = dev.as_ptr().cast_mut();
    ioctl(
        sock,
        libc::SIOCADDRT,
        (&raw mut rt).cast(),
        "adding default route",
    )
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`).
#[cfg(kani)]
mod verified {
    use super::*;

    /// Of every prefix length, the mask has that many ones, in front.
    #[kani::proof]
    fn masks_are_prefixes() {
        let prefix: u8 = kani::any();
        let mask = u32::from(prefix_to_mask(prefix));
        assert!(mask.count_ones() == u32::from(prefix.min(32)));
        assert!(mask.leading_ones() == mask.count_ones());
    }

    /// Of every address, the kernel gets its bytes in order.
    #[kani::proof]
    fn addresses_keep_their_bytes() {
        let ip = Ipv4Addr::from(kani::any::<u32>());
        let raw = sockaddr_in(ip);
        // After the port.
        for i in 0..4 {
            assert!(raw.sa_data[2 + i].to_ne_bytes()[0] == ip.octets()[i]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_macs() {
        for prefix in 0..=32 {
            let mask = u32::from(prefix_to_mask(prefix));
            assert_eq!(mask.leading_ones(), u32::from(prefix));
            assert_eq!(mask.count_ones(), u32::from(prefix));
        }
        assert_eq!(
            parse_mac("06:00:ab:CD:ef:01"),
            Some([6, 0, 0xab, 0xcd, 0xef, 1])
        );
        for bad in [
            "",
            "06:00:ab:cd:ef",
            "06:00:ab:cd:ef:01:02",
            "06:00:ab:cd:ef:g1",
        ] {
            assert_eq!(parse_mac(bad), None, "{bad}");
        }
    }
}
