//! Static interface configuration with classic `SIOC*` ioctls, so the
//! initramfs doesn't need `ip` or a netlink library.

use std::ffi::CString;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};

use anyhow::{Context, Result, bail};
use ownlab_api::guest::GuestConfig;
use rustix::net::{AddressFamily, SocketType};

use crate::log;

pub fn configure(config: &GuestConfig) -> Result<()> {
    let sock =
        rustix::net::socket(AddressFamily::INET, SocketType::DGRAM, None).context("socket")?;

    set_up(&sock, "lo")?;

    for iface in &config.interfaces {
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

fn set_up(sock: &OwnedFd, name: &str) -> Result<()> {
    let mut req = ifreq(name)?;
    ioctl(
        sock,
        libc::SIOCGIFFLAGS,
        (&raw mut req).cast(),
        "SIOCGIFFLAGS",
    )?;
    // SAFETY: SIOCGIFFLAGS filled the flags member of the union.
    let flags = unsafe { req.ifr_ifru.ifru_flags };
    let up = libc::c_short::try_from(libc::IFF_UP | libc::IFF_RUNNING).expect("flags fit");
    req.ifr_ifru.ifru_flags = flags | up;
    ioctl(
        sock,
        libc::SIOCSIFFLAGS,
        (&raw mut req).cast(),
        "SIOCSIFFLAGS",
    )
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
