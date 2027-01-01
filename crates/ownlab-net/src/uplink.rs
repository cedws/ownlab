//! Sockets in the host's network namespace, opened on request.
//!
//! The supervisor stays in the host's namespaces and serves a Unix socket;
//! the egress relay ([`crate::egress`]), in a namespace of its own, asks it
//! for one connected TCP or UDP socket per flow and receives the file
//! descriptor (`SCM_RIGHTS`). A socket keeps the namespace it was created
//! in, so the relay can then use it directly: the kernel's own TCP/IP stack
//! does all the work on both sides and nothing here parses packets.
//!
//! The supervisor checks every destination again ([`resolve`]): nothing on
//! the host itself (its loopback, its own addresses, its tailscaled's
//! service address), no link-local, multicast, or broadcast addresses. Flows to [`UPSTREAM_DNS_IP`] port 53
//! go to the host's resolver.
//!
//! Protocol, one request per connection: the client sends one line,
//! `tcp <addr:port>` or `udp <addr:port> <local port>`; the server answers
//! with one byte, `0` with the socket attached or `1` followed by an error
//! message, and closes the connection.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpStream, UdpSocket, UnixListener, UnixStream};

use crate::UPSTREAM_DNS_IP;

/// How long the host may take to establish a TCP connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the relay waits for the supervisor.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(35);

/// A request for one host socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// A TCP connection to `dst`.
    Tcp(SocketAddr),
    /// A UDP socket connected to `dst`, bound to `port` on the host (0: any).
    /// Asking for the port of a live socket of the same flow source keeps
    /// one host port per source, like an endpoint-independent NAT.
    Udp { dst: SocketAddr, port: u16 },
}

impl Request {
    fn encode(self) -> String {
        match self {
            Self::Tcp(dst) => format!("tcp {dst}\n"),
            Self::Udp { dst, port } => format!("udp {dst} {port}\n"),
        }
    }

    fn parse(line: &str) -> Option<Self> {
        let mut words = line.split(' ');
        let req = match (words.next()?, words.next()?.parse().ok()?) {
            ("tcp", dst) => Self::Tcp(dst),
            ("udp", dst) => Self::Udp {
                dst,
                port: words.next()?.parse().ok()?,
            },
            _ => return None,
        };
        words.next().is_none().then_some(req)
    }

    fn dst(self) -> SocketAddr {
        match self {
            Self::Tcp(dst) | Self::Udp { dst, .. } => dst,
        }
    }
}

/// Addresses no flow may reach through the uplink, whatever the policy:
/// the host's loopback, link-local, multicast, and broadcast addresses, and
/// the service address of the host's own tailscaled. (An IPv4-mapped IPv6
/// address is the IPv4 address it maps.)
pub fn forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip == crate::TAILSCALE_SERVICE_IP
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.octets()[0] == 0
        }
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => forbidden(IpAddr::V4(v4)),
            None => {
                ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_unicast_link_local()
                    // Tailscale's IPv6 service address.
                    || ip == Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53)
            }
        },
    }
}

/// The first usable `nameserver` of a resolv.conf.
pub fn nameserver(resolv_conf: &str) -> Option<IpAddr> {
    resolv_conf.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("nameserver"))
            .then(|| words.next()?.parse().ok())
            .flatten()
    })
}

/// Where the host connects a flow to `dst`, or why it refuses.
///
/// `host_addrs` are the host's own addresses: under ownlab they are not the
/// host, so instances can't reach services on the host through them.
pub fn resolve(
    dst: SocketAddr,
    resolv_conf: &str,
    host_addrs: &[IpAddr],
) -> io::Result<SocketAddr> {
    if dst == SocketAddr::V4(SocketAddrV4::new(UPSTREAM_DNS_IP, 53)) {
        return nameserver(resolv_conf)
            .map(|ip| SocketAddr::new(ip, 53))
            .ok_or_else(|| io::Error::other("the host's resolv.conf has no usable nameserver"));
    }
    let ip = dst.ip().to_canonical();
    if forbidden(ip) || host_addrs.contains(&ip) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not reachable through the uplink", dst.ip()),
        ));
    }
    Ok(dst)
}

fn host_addresses() -> Vec<IpAddr> {
    nix::ifaddrs::getifaddrs()
        .map(|addrs| {
            addrs
                .filter_map(|a| {
                    let a = a.address?;
                    a.as_sockaddr_in()
                        .map(|a| IpAddr::V4(a.ip()))
                        .or_else(|| a.as_sockaddr_in6().map(|a| IpAddr::V6(a.ip())))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The supervisor's side: serve requests on `listener` until dropped.
/// `resolv_conf` is the host's (read again for every DNS flow, so a
/// changed resolver is picked up).
pub async fn serve(listener: UnixListener, resolv_conf: PathBuf) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                tracing::warn!("uplink: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let resolv_conf = resolv_conf.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(stream, &resolv_conf).await {
                tracing::debug!("uplink: {e}");
            }
        });
    }
}

async fn handle(mut stream: UnixStream, resolv_conf: &Path) -> io::Result<()> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        stream.read_exact(&mut b).await?;
        if b[0] == b'\n' {
            break;
        }
        if line.len() >= 64 {
            return Err(io::Error::other("request too long"));
        }
        line.push(b[0]);
    }
    let req = std::str::from_utf8(&line)
        .ok()
        .and_then(Request::parse)
        .ok_or_else(|| io::Error::other("malformed request"))?;
    match open(req, resolv_conf).await {
        Ok(fd) => send(&stream, &[0], Some(fd.as_fd())).await,
        Err(e) => {
            tracing::debug!(?req, "uplink: {e}");
            let mut msg = vec![1];
            msg.extend_from_slice(e.to_string().as_bytes());
            msg.truncate(200);
            send(&stream, &msg, None).await
        }
    }
}

async fn open(req: Request, resolv_conf: &Path) -> io::Result<OwnedFd> {
    let resolv = if req.dst().ip() == IpAddr::V4(UPSTREAM_DNS_IP) {
        tokio::fs::read_to_string(resolv_conf).await?
    } else {
        String::new()
    };
    let target = resolve(req.dst(), &resolv, &host_addresses())?;
    match req {
        Request::Tcp(_) => {
            let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
            Ok(tcp.into_std()?.into())
        }
        Request::Udp { port, .. } => match udp_socket(target, port) {
            // The port was released in the meantime and taken by someone
            // else: any port will do.
            Err(e) if port != 0 && e.kind() == io::ErrorKind::AddrInUse => udp_socket(target, 0),
            r => r,
        },
    }
}

fn udp_socket(target: SocketAddr, port: u16) -> io::Result<OwnedFd> {
    let (family, any) = match target {
        SocketAddr::V4(_) => (AddressFamily::INET, IpAddr::from(Ipv4Addr::UNSPECIFIED)),
        SocketAddr::V6(_) => (
            AddressFamily::INET6,
            IpAddr::from(std::net::Ipv6Addr::UNSPECIFIED),
        ),
    };
    let fd = rustix::net::socket_with(
        family,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    // Every flow of one source shares a host port; each socket is
    // connected to its own destination, so the kernel delivers replies to
    // the right one and drops datagrams from anyone else. SO_REUSEPORT
    // requires the same user for every socket on the port.
    rustix::net::sockopt::set_socket_reuseport(&fd, true)?;
    rustix::net::bind(&fd, &SocketAddr::new(any, port))?;
    rustix::net::connect(&fd, &target)?;
    Ok(fd)
}

async fn send(
    stream: &UnixStream,
    msg: &[u8],
    fd: Option<std::os::fd::BorrowedFd<'_>>,
) -> io::Result<()> {
    let fds: Vec<_> = fd.into_iter().collect();
    loop {
        stream.writable().await?;
        let r = stream.try_io(Interest::WRITABLE, || {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            if !fds.is_empty() {
                control.push(SendAncillaryMessage::ScmRights(&fds));
            }
            rustix::net::sendmsg(
                stream,
                &[IoSlice::new(msg)],
                &mut control,
                SendFlags::NOSIGNAL,
            )
            .map_err(io::Error::from)
        });
        match r {
            Ok(n) if n == msg.len() => return Ok(()),
            Ok(_) => return Err(io::Error::other("short write")),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
}

/// The relay's side: a client for the supervisor's socket.
#[derive(Debug, Clone)]
pub struct Uplink {
    path: PathBuf,
}

impl Uplink {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// A TCP connection from the host to `dst`.
    pub async fn tcp(&self, dst: SocketAddr) -> io::Result<TcpStream> {
        let fd = self.request(Request::Tcp(dst)).await?;
        let tcp = std::net::TcpStream::from(fd);
        tcp.set_nonblocking(true)?;
        TcpStream::from_std(tcp)
    }

    /// A UDP socket on the host connected to `dst`, bound to `port` if it
    /// is still available (0: any port).
    pub async fn udp(&self, dst: SocketAddr, port: u16) -> io::Result<UdpSocket> {
        let fd = self.request(Request::Udp { dst, port }).await?;
        let udp = std::net::UdpSocket::from(fd);
        udp.set_nonblocking(true)?;
        UdpSocket::from_std(udp)
    }

    /// Does the host have an IPv6 route to the internet? (Asks for a UDP
    /// socket connected to a public IPv6 address, which sends nothing.)
    pub async fn has_ipv6(&self) -> bool {
        let probe = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
            53,
        );
        self.request(Request::Udp {
            dst: probe,
            port: 0,
        })
        .await
        .is_ok()
    }

    async fn request(&self, req: Request) -> io::Result<OwnedFd> {
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let mut stream = UnixStream::connect(&self.path).await?;
            stream.write_all(req.encode().as_bytes()).await?;
            loop {
                stream.readable().await?;
                match stream.try_io(Interest::READABLE, || receive(&stream)) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    r => return r,
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "uplink request timed out"))?
    }
}

fn receive(stream: &UnixStream) -> io::Result<OwnedFd> {
    let mut buf = [0u8; 256];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = rustix::net::recvmsg(
        stream,
        &mut [IoSliceMut::new(&mut buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let fd = control.drain().find_map(|m| match m {
        RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
        _ => None,
    });
    match (buf.get(..msg.bytes), fd) {
        (Some([0, ..]), Some(fd)) => Ok(fd),
        (Some([1, err @ ..]), _) => {
            Err(io::Error::other(String::from_utf8_lossy(err).into_owned()))
        }
        _ => Err(io::Error::other("malformed uplink response")),
    }
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`): for
/// every address there is.
#[cfg(kani)]
mod verified {
    use super::*;

    /// Whether `ip` is in `net/prefix`.
    fn within(ip: u32, net: [u8; 4], prefix: u32) -> bool {
        (ip ^ u32::from_be_bytes(net)) >> (32 - prefix) == 0
    }

    /// The IPv4 addresses that are out of reach are these.
    #[kani::proof]
    fn forbidden_v4() {
        let ip: u32 = kani::any();
        let out_of_reach = within(ip, [0, 0, 0, 0], 8)
            || within(ip, [127, 0, 0, 0], 8)
            || within(ip, [169, 254, 0, 0], 16)
            || within(ip, [224, 0, 0, 0], 4)
            || ip == u32::MAX
            || ip == u32::from_be_bytes([100, 100, 100, 100]);
        assert!(forbidden(IpAddr::V4(ip.into())) == out_of_reach);
    }

    /// Writing an IPv4 address as an IPv6 one doesn't get around it.
    #[kani::proof]
    #[kani::unwind(9)]
    fn forbidden_mapped() {
        let ip: u32 = kani::any();
        let v4 = std::net::Ipv4Addr::from(ip);
        assert!(forbidden(IpAddr::V6(v4.to_ipv6_mapped())) == forbidden(IpAddr::V4(v4)));
    }

    /// The host's own IPv6 addresses for itself and its links are out of
    /// reach.
    #[kani::proof]
    #[kani::unwind(17)]
    fn forbidden_v6() {
        let bits: u128 = kani::any();
        let local = bits <= 1 || bits >> 118 == 0xfe80 >> 6 || bits >> 120 == 0xff;
        let out = forbidden(IpAddr::V6(Ipv6Addr::from(bits)));
        assert!(!local || out);
        let service = 0xfd7a_115c_a1e0_0000_0000_0000_0000_0053;
        assert!(!out || local || bits == service || bits >> 32 == 0xffff);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The model is `proofs/Ownlab/Uplink.lean`.
    #[test]
    fn resolves_as_the_model_says() {
        for line in include_str!("../testdata/uplink.txt").lines().skip(2) {
            let w: Vec<&str> = line.split(' ').collect();
            let dst = SocketAddr::new(w[0].parse().unwrap(), w[1].parse().unwrap());
            let resolv = match w[2] {
                "none" => "search example.com\n".to_owned(),
                ip => format!("# the host's\nnameserver {ip}\n"),
            };
            let host = w[3].split(',').filter(|h| *h != "none");
            let host: Vec<IpAddr> = host.map(|h| h.parse().unwrap()).collect();
            let expected = (w[4] != "none")
                .then(|| SocketAddr::new(w[4].parse().unwrap(), w[5].parse().unwrap()));
            assert_eq!(resolve(dst, &resolv, &host).ok(), expected, "{line}");
        }
    }

    #[test]
    fn requests_round_trip() {
        for req in [
            Request::Tcp("1.2.3.4:443".parse().unwrap()),
            Request::Tcp("[2606:4700::1111]:443".parse().unwrap()),
            Request::Udp {
                dst: "8.8.8.8:53".parse().unwrap(),
                port: 40000,
            },
        ] {
            let line = req.encode();
            assert_eq!(Request::parse(line.trim_end()), Some(req));
        }
        for bad in [
            "",
            "tcp",
            "tcp 1.2.3.4",
            "udp 1.2.3.4:5",
            "tcp ::1:5",
            "tcp 1.2.3.4:5 6",
            "icmp 1.2.3.4:0",
        ] {
            assert_eq!(Request::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn nameserver_skips_unusable_entries() {
        let conf = "# generated\nsearch lan\nnameserver fe80::1%eth0\nnameserver 192.168.1.1\nnameserver 1.1.1.1\n";
        assert_eq!(nameserver(conf), Some("192.168.1.1".parse().unwrap()));
        assert_eq!(nameserver("nameserver ::1\n"), Some("::1".parse().unwrap()));
        assert_eq!(nameserver("search lan\n"), None);
    }

    #[test]
    fn resolve_maps_dns_and_refuses_the_host() {
        let host = ["192.168.1.10".parse().unwrap()];
        let conf = "nameserver 127.0.0.53\n";
        let dns = SocketAddr::V4(SocketAddrV4::new(UPSTREAM_DNS_IP, 53));
        assert_eq!(
            resolve(dns, conf, &host).unwrap(),
            "127.0.0.53:53".parse().unwrap()
        );
        assert!(resolve(dns, "", &host).is_err());
        // Other ports of the DNS address are link-local like any other.
        assert!(
            resolve(
                SocketAddr::V4(SocketAddrV4::new(UPSTREAM_DNS_IP, 80)),
                conf,
                &host
            )
            .is_err()
        );
        for ok in ["93.184.216.34:443", "[2606:4700::1111]:443"] {
            let ok = ok.parse().unwrap();
            assert_eq!(resolve(ok, conf, &host).unwrap(), ok);
        }
        for bad in [
            "127.0.0.1:22",
            "192.168.1.10:22",
            "169.254.169.254:80",
            "0.0.0.0:80",
            "0.1.2.3:80",
            "224.0.0.251:5353",
            "255.255.255.255:67",
            "100.100.100.100:80",
            "[::1]:22",
            "[::ffff:127.0.0.1]:22",
            "[::ffff:192.168.1.10]:22",
            "[fe80::1]:22",
            "[ff02::1]:5353",
            "[fd7a:115c:a1e0::53]:53",
        ] {
            let err = resolve(bad.parse().unwrap(), conf, &host).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{bad}");
        }
    }
}
