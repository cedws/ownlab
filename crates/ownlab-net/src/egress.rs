//! The egress relay: the namespace's way out.
//!
//! The relay runs on a thread of its own in a private network namespace,
//! linked to ownlab's by a veth pair ([`UPLINK`] there, `relay0` here) and
//! holding its default route. ownlab's firewall decides what may leave
//! (the uplink is an ordinary interface to it); everything that arrives
//! here is terminated with `TPROXY` and continued from the host by the
//! supervisor ([`Uplink`]). Packets are not rewritten, so the local address
//! of an accepted TCP connection is where the client was going, and UDP
//! datagrams carry their original destination (`IP_RECVORIGDSTADDR`).
//!
//! Nothing else ever binds a port in the relay's namespace. That matters
//! for UDP, whose reply sockets bind the addresses and ports of remote
//! destinations: in a shared namespace, any local socket on the same port
//! (tailscaled's, say) would block them.
//!
//! **TCP**: each accepted connection gets a host connection to the same
//! destination, and bytes are copied both ways. If the host can't connect,
//! the client gets a reset. Keepalives notice when a side is gone, which
//! includes an instance that may no longer reach the destination: the
//! firewall drops its answers.
//!
//! **UDP**: one flow per (source, destination). A flow has a host socket
//! connected to the destination and a *reply socket* here: transparent,
//! bound to the destination's address and connected to the source, so that
//! replies carry the right source and the flow's later datagrams arrive on
//! it directly. The flows of one source share a host port
//! (endpoint-independent mapping, which keeps NAT traversal working, e.g.
//! for tailscaled), but only a flow's own destination can answer. Flows end
//! after a period without traffic.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrStorage, setsockopt, sockopt};
use ownlab_nft::{
    BaseChain, Element, Family, Field, Hook, Interface, KeyType, L4Proto, Nft, Rule, Ruleset,
    SetSpec, Value, Verdict,
};
use rustix::net::{AddressFamily, SocketFlags, SocketType};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use rtnetlink::RouteMessageBuilder;
use rtnetlink::packet_route::route::{RouteScope, RouteType};

use crate::limit::{Limiter, Limits, Owners, Slot};
use crate::links::Links;
use crate::uplink::Uplink;
use crate::{RELAY_IP, RELAY_IP6, UPLINK, UPLINK_DUMMY_IP, UPLINK_IP, UPLINK_IP6};

/// The relay's end of the link.
const RELAY_IF: &str = "relay0";
/// Port of the TCP and UDP listeners on 127.0.0.1.
const PORT: u16 = 15001;
/// Firewall mark of diverted packets, and the routing table that delivers
/// them locally.
const MARK: u32 = 0x6f6c;
/// Where `mangle` sits among a hook's chains: after routing decisions
/// that need the packet unmarked, before filtering.
const MANGLE_PRIORITY: i32 = -150;
/// Concurrent TCP connections, and as many UDP flows (each holds two file
/// descriptors), of ownlab itself.
const MAX_OWN_FLOWS: usize = 4096;
/// The same of all instances, if the process may have enough files open.
/// Less for each project and instance, so that one can't take those of the
/// others.
const MAX_FLOWS: Limits = Limits {
    total: 16_384,
    per_project: 4096,
    per_client: 1024,
};
/// TCP connections end when a side stops answering for about this long.
const TCP_DEAD: Duration = Duration::from_secs(120);
/// UDP flows end after this long without traffic...
const UDP_IDLE: Duration = Duration::from_secs(180);
/// ...or this long for DNS, where each query usually has its own flow.
const DNS_IDLE: Duration = Duration::from_secs(10);
/// Datagrams relayed per wakeup before giving other flows a turn.
const BATCH: usize = 64;

/// Start the relay and connect the calling thread's network namespace to
/// it: afterwards [`UPLINK`] holds the default route. Runs until the
/// process exits. `links` is the caller's netlink connection, and `owners`
/// says whose the instances are.
pub async fn start(uplink: Uplink, links: &Links, owners: &Owners) -> Result<()> {
    let owners = owners.clone();
    let ns_pid = std::process::id();
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("egress-relay".into())
        .spawn(move || {
            // SAFETY: a new network namespace only affects this thread (and
            // what it spawns); FILES is not among the flags.
            let unshared =
                unsafe { rustix::thread::unshare_unsafe(rustix::thread::UnshareFlags::NEWNET) }
                    .context("creating the relay's network namespace");
            let rt = unshared.and_then(|()| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .context("starting the relay's runtime")
            });
            let rt = match rt {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = tx.send(Err(e));
                    return;
                }
            };
            // Netlink sockets opened from here on belong to the new
            // namespace, as does everything this thread binds.
            match rt.block_on(setup(ns_pid, uplink, owners)) {
                Ok(relay) => {
                    let _ = tx.send(Ok(()));
                    rt.block_on(relay.run());
                }
                Err(e) => {
                    let _ = tx.send(Err(e));
                }
            }
        })
        .context("starting the relay thread")?;
    rx.await.context("relay thread failed")??;

    let uplink_index = links.require(UPLINK).await?;
    links
        .add_address(uplink_index, UPLINK_IP.into(), 30)
        .await?;
    // IPv6 too, routed only while the host has IPv6 itself
    // ([`Links::set_ipv6_egress`]). No duplicate detection: the link has
    // only the two ends, and the address would be unusable for a second.
    crate::links::sysctl(&format!("net/ipv6/conf/{UPLINK}/accept_dad"), "0")?;
    links
        .add_address(uplink_index, UPLINK_IP6.into(), 126)
        .await?;
    links
        .add_address(uplink_index, UPLINK_DUMMY_IP.into(), 32)
        .await?;
    links.up(uplink_index).await?;
    links
        .route_replace(
            RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                .gateway(RELAY_IP)
                .output_interface(uplink_index)
                .pref_source(UPLINK_IP)
                .build(),
        )
        .await
        .context("routing through the relay")
}

/// On the relay's thread, in its new network namespace: link it to the
/// namespace of `ns_pid`, divert everything arriving to the listeners.
async fn setup(ns_pid: u32, uplink: Uplink, owners: Owners) -> Result<Relay> {
    // Diverted packets carry MARK, which routes every destination locally.
    // With `src_valid_mark` on, the source check would look the client's
    // address up with that mark too, find it local, and drop the packet
    // (`IP_LOCAL_SOURCE`). New namespaces inherit the host's setting, which
    // WireGuard and Tailscale turn on, so turn it off before the link exists.
    for conf in ["all", "default"] {
        crate::links::sysctl(&format!("net/ipv4/conf/{conf}/src_valid_mark"), "0")?;
    }
    let links = Links::new()?;
    let lo = links.require("lo").await?;
    links.up(lo).await?;
    links
        .create_veth(RELAY_IF, UPLINK, ns_pid)
        .await
        .context("linking the relay to ownlab's namespace")?;
    let relay_if = links.require(RELAY_IF).await?;
    links.add_address(relay_if, RELAY_IP.into(), 30).await?;
    crate::links::sysctl(&format!("net/ipv6/conf/{RELAY_IF}/accept_dad"), "0")?;
    links.add_address(relay_if, RELAY_IP6.into(), 126).await?;
    links.up(relay_if).await?;
    links
        .route_replace(
            RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
                .gateway(UPLINK_IP6)
                .build(),
        )
        .await
        .context("routing IPv6 replies")?;
    // Replies to every client (instances, ownlab itself) go back over the link.
    links
        .route_replace(
            RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                .gateway(UPLINK_IP)
                .build(),
        )
        .await
        .context("routing replies")?;
    links
        .add_fwmark_rule(MARK, MARK)
        .await
        .context("adding the fwmark rule")?;
    // Everything marked is delivered locally, wherever it was going.
    links
        .route_replace(
            RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                .output_interface(lo)
                .table_id(MARK)
                .kind(RouteType::Local)
                .scope(RouteScope::Host)
                .build(),
        )
        .await
        .context("routing diverted packets locally")?;
    links
        .route_replace(
            RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
                .output_interface(lo)
                .table_id(MARK)
                .kind(RouteType::Local)
                .scope(RouteScope::Host)
                .build(),
        )
        .await
        .context("routing diverted IPv6 packets locally")?;
    load_relay_rules()?;
    Ok(Relay::bind(uplink, owners)?)
}

/// The relay's table: diverts what arrives over the link to its listeners,
/// without rewriting the packets (so it sees the instances' own addresses).
fn load_relay_rules() -> Result<()> {
    let rule = || Rule::new(Family::Inet);
    let mut table = Ruleset::replace(Family::Inet, "relay");
    table.chain(
        "prerouting",
        Some(BaseChain::new(
            Hook::Prerouting,
            MANGLE_PRIORITY,
            Verdict::Accept,
        )),
    );
    // Later packets of a flow belong to its socket.
    let l4 = table.set(
        &SetSpec::anonymous(&[KeyType::InetProto]),
        &[
            Element::new(vec![Value::Proto(6)]),
            Element::new(vec![Value::Proto(17)]),
        ],
    );
    table.rule(
        "prerouting",
        &rule()
            .lookup(&[Field::L4Proto], &l4, false)
            .transparent_socket()
            .set_mark(MARK)
            .accept(),
    );
    for proto in [L4Proto::Tcp, L4Proto::Udp] {
        for listener in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            table.rule(
                "prerouting",
                &rule()
                    .iif(Interface::Is(RELAY_IF))
                    .l4proto(proto)
                    .tproxy(listener, PORT)
                    .set_mark(MARK)
                    .accept(),
            );
        }
    }
    Nft::new()?.apply(&table.into_batch())?;
    Ok(())
}

/// The relay's listeners.
#[derive(Debug)]
struct Relay {
    tcp: TcpListener,
    udp: UdpSocket,
    tcp6: TcpListener,
    udp6: UdpSocket,
    uplink: Uplink,
    owners: Owners,
}

impl Relay {
    /// Bind the listeners on `127.0.0.1:`[`PORT`] and `[::1]:`[`PORT`].
    /// Must be called within a Tokio runtime.
    fn bind(uplink: Uplink, owners: Owners) -> io::Result<Self> {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT));
        let addr6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, PORT, 0, 0));
        Ok(Self {
            tcp: tcp_listener(addr)?,
            udp: udp_listener(addr)?,
            tcp6: tcp_listener(addr6)?,
            udp6: udp_listener(addr6)?,
            uplink,
            owners,
        })
    }

    /// Relay flows until dropped.
    async fn run(self) {
        let udp = Arc::new(Udp {
            uplink: self.uplink.clone(),
            limits: Flows::new(&self.owners),
            flows: Mutex::default(),
            ports: Mutex::default(),
        });
        let tcp = Flows::new(&self.owners);
        tokio::join!(
            tcp_loop(self.tcp, self.uplink.clone(), tcp.clone()),
            tcp_loop(self.tcp6, self.uplink, tcp),
            Arc::clone(&udp).run(self.udp),
            udp.run(self.udp6),
        );
    }
}

/// A socket that may use addresses that aren't local (needs
/// `CAP_NET_ADMIN` in the namespace), of `addr`'s family.
fn transparent(ty: SocketType, addr: &SocketAddr) -> io::Result<OwnedFd> {
    let family = match addr {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let fd = rustix::net::socket_with(
        family,
        ty,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    match addr {
        SocketAddr::V4(_) => setsockopt(&fd, sockopt::IpTransparent, &true)?,
        SocketAddr::V6(_) => {
            rustix::net::sockopt::set_ipv6_v6only(&fd, true)?;
            let on: libc::c_int = 1;
            // SAFETY: `fd` is a socket and `on` an int that outlives the call.
            let r = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_IPV6,
                    libc::IPV6_TRANSPARENT,
                    (&raw const on).cast(),
                    libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).expect("small"),
                )
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(fd)
}

fn tcp_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let fd = transparent(SocketType::STREAM, &addr)?;
    rustix::net::sockopt::set_socket_reuseaddr(&fd, true)?;
    rustix::net::bind(&fd, &addr)?;
    rustix::net::listen(&fd, 1024)?;
    TcpListener::from_std(fd.into())
}

fn udp_listener(addr: SocketAddr) -> io::Result<UdpSocket> {
    let fd = transparent(SocketType::DGRAM, &addr)?;
    match addr {
        SocketAddr::V4(_) => setsockopt(&fd, sockopt::Ipv4OrigDstAddr, &true)?,
        SocketAddr::V6(_) => setsockopt(&fd, sockopt::Ipv6OrigDstAddr, &true)?,
    }
    rustix::net::bind(&fd, &addr)?;
    UdpSocket::from_std(fd.into())
}

/// The namespace's end of a UDP flow: sends as `local`, to `peer` only.
fn reply_socket(local: SocketAddr, peer: SocketAddr) -> io::Result<UdpSocket> {
    let fd = transparent(SocketType::DGRAM, &local)?;
    // Other sources' flows to the same destination bind the same address.
    rustix::net::sockopt::set_socket_reuseaddr(&fd, true)?;
    rustix::net::bind(&fd, &local)?;
    rustix::net::connect(&fd, &peer)?;
    UdpSocket::from_std(fd.into())
}

/// `most`, or less if this process may only have `files` open: TCP and UDP
/// flows, with two each, mustn't take more than a quarter of them.
fn flows_within(most: Limits, files: u64) -> Limits {
    let total = usize::try_from(files / 16).unwrap_or(usize::MAX);
    let total = total.clamp(64, most.total);
    Limits {
        total,
        per_project: most.per_project.min(total / 4),
        per_client: most.per_client.min(total / 8),
    }
}

/// Limits on open flows.
#[derive(Clone)]
struct Flows {
    instances: Arc<Limiter>,
    own: Arc<Limiter>,
}

impl Flows {
    fn new(owners: &Owners) -> Self {
        let files = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        let most = flows_within(MAX_FLOWS, files.current.unwrap_or(u64::MAX));
        let own = Limits {
            total: MAX_OWN_FLOWS,
            per_project: MAX_OWN_FLOWS,
            per_client: MAX_OWN_FLOWS,
        };
        Self {
            instances: Limiter::new(owners, most),
            own: Limiter::new(owners, own),
        }
    }

    fn acquire(&self, src: IpAddr) -> Option<Slot> {
        let own: [IpAddr; 3] = [UPLINK_IP.into(), UPLINK_DUMMY_IP.into(), UPLINK_IP6.into()];
        if own.contains(&src) {
            self.own.acquire(src)
        } else {
            self.instances.acquire(src)
        }
    }
}

async fn tcp_loop(listener: TcpListener, uplink: Uplink, limits: Flows) {
    loop {
        let (client, src) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // E.g. out of file descriptors: back off instead of spinning.
                tracing::warn!("egress: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(slot) = limits.acquire(src.ip()) else {
            tracing::debug!(%src, "egress: too many TCP connections");
            reset(&client);
            continue;
        };
        // The address the client connected to: TPROXY doesn't rewrite it.
        let Ok(dst) = client.local_addr() else {
            continue;
        };
        let uplink = uplink.clone();
        tokio::spawn(async move {
            let _slot = slot;
            match uplink.tcp(dst).await {
                Ok(host) => relay_tcp(client, host).await,
                Err(e) => {
                    tracing::debug!(%dst, "egress: {e}");
                    reset(&client);
                }
            }
        });
    }
}

async fn relay_tcp(mut client: TcpStream, mut host: TcpStream) {
    // The endpoints decide about Nagle; the relay forwards right away.
    let _ = client.set_nodelay(true);
    let _ = host.set_nodelay(true);
    for side in [&client, &host] {
        if let Err(e) = keepalive(side) {
            tracing::debug!("egress: keepalive: {e}");
        }
    }
    crate::relay::relay(&mut client, &mut host).await;
}

/// Fail the connection once its peer hasn't answered for two minutes.
pub fn keepalive(tcp: &TcpStream) -> io::Result<()> {
    use rustix::net::sockopt;
    sockopt::set_tcp_keepidle(tcp, TCP_DEAD / 2)?;
    sockopt::set_tcp_keepintvl(tcp, TCP_DEAD / 8)?;
    sockopt::set_tcp_keepcnt(tcp, 4)?;
    let ms = u32::try_from(TCP_DEAD.as_millis()).expect("small");
    sockopt::set_tcp_user_timeout(tcp, ms)?;
    sockopt::set_socket_keepalive(tcp, true)?;
    Ok(())
}

/// Close with RST, as a refused connection would.
fn reset(tcp: &TcpStream) {
    let _ = rustix::net::sockopt::set_socket_linger(tcp, Some(Duration::ZERO));
}

type FlowKey = (SocketAddr, SocketAddr);

struct Udp {
    uplink: Uplink,
    limits: Flows,
    /// Host sockets of live flows, by (source, destination).
    flows: Mutex<HashMap<FlowKey, Arc<UdpSocket>>>,
    ports: Mutex<Ports>,
}

/// The host port that each source's flows leave from, and how many flows
/// have it.
#[derive(Debug, Default)]
struct Ports(HashMap<SocketAddr, (u16, usize)>);

impl Ports {
    /// The port to ask the host for; 0 is any.
    fn wanted(&self, src: SocketAddr) -> u16 {
        self.0.get(&src).map_or(0, |p| p.0)
    }

    /// A flow was opened, and got `port`.
    fn opened(&mut self, src: SocketAddr, port: u16) {
        let entry = self.0.entry(src).or_insert((port, 0));
        if entry.0 != port {
            *entry = (port, 0);
        }
        entry.1 += 1;
    }

    /// A flow that had `port` has ended.
    fn closed(&mut self, src: SocketAddr, port: u16) {
        if let Some(entry) = self.0.get_mut(&src)
            && entry.0 == port
        {
            entry.1 -= 1;
            if entry.1 == 0 {
                self.0.remove(&src);
            }
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

thread_local! {
    static SCRATCH: RefCell<Vec<u8>> = RefCell::new(vec![0; 65536]);
}

impl Udp {
    /// First datagrams of flows arrive on the listener (later ones go to
    /// the flow's reply socket).
    async fn run(self: Arc<Self>, listener: UdpSocket) {
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, src, dst) = match recv_orig(&listener, &mut buf).await {
                Ok(Some(d)) => d,
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!("egress: UDP receive: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            tracing::trace!(%src, %dst, n, "egress: UDP datagram on the listener");
            let existing = lock(&self.flows).get(&(src, dst)).cloned();
            let host = match existing {
                Some(host) => host,
                None => match self.open(src, dst).await {
                    Ok(host) => host,
                    Err(e) => {
                        tracing::debug!(%src, %dst, "egress: {e}");
                        continue;
                    }
                },
            };
            send_now(&host, &buf[..n]);
        }
    }

    async fn open(
        self: &Arc<Self>,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> io::Result<Arc<UdpSocket>> {
        let slot = self
            .limits
            .acquire(src.ip())
            .ok_or_else(|| io::Error::other("too many UDP flows"))?;
        let port = lock(&self.ports).wanted(src);
        let host = Arc::new(self.uplink.udp(dst, port).await?);
        let port = host.local_addr()?.port();
        let reply = reply_socket(dst, src)?;
        lock(&self.ports).opened(src, port);
        tracing::debug!(%src, %dst, host_port = port, "egress: new UDP flow");
        lock(&self.flows).insert((src, dst), Arc::clone(&host));
        let pump = Arc::clone(self).pump(src, dst, Arc::clone(&host), reply, port);
        tokio::spawn(async move {
            let _slot = slot;
            pump.await;
        });
        Ok(host)
    }

    /// Relay one flow both ways until it goes idle.
    async fn pump(
        self: Arc<Self>,
        src: SocketAddr,
        dst: SocketAddr,
        host: Arc<UdpSocket>,
        reply: UdpSocket,
        port: u16,
    ) {
        let idle = if dst.port() == 53 { DNS_IDLE } else { UDP_IDLE };
        loop {
            tokio::select! {
                r = reply.readable() => if r.is_ok() { relay_batch(&reply, &host) },
                r = host.readable() => if r.is_ok() { relay_batch(&host, &reply) },
                () = tokio::time::sleep(idle) => break,
            }
        }
        lock(&self.flows).remove(&(src, dst));
        lock(&self.ports).closed(src, port);
    }
}

/// Move up to [`BATCH`] datagrams from `from` to `to`. Like any router, drop
/// datagrams the destination socket has no room for.
fn relay_batch(from: &UdpSocket, to: &UdpSocket) {
    SCRATCH.with_borrow_mut(|buf| {
        for _ in 0..BATCH {
            match from.try_recv(buf) {
                Ok(n) => send_now(to, &buf[..n]),
                // Drained (readiness is cleared), or e.g. ECONNREFUSED
                // from an ICMP error: either way, wait for the next one.
                Err(_) => return,
            }
        }
    });
}

/// Send without waiting, dropping the datagram if the socket buffer is
/// full. (Not `try_send`: that fails until the runtime has seen the socket
/// become writable, which a new socket hasn't yet.)
fn send_now(sock: &UdpSocket, data: &[u8]) {
    let _ = rustix::net::send(sock, data, rustix::net::SendFlags::DONTWAIT);
}

/// Receive a datagram with its source and original destination.
async fn recv_orig(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr, SocketAddr)>> {
    loop {
        sock.readable().await?;
        match sock.try_io(tokio::io::Interest::READABLE, || recv_orig_now(sock, buf)) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            r => return r,
        }
    }
}

fn recv_orig_now(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr, SocketAddr)>> {
    let mut iov = [io::IoSliceMut::new(buf)];
    let mut cmsg = nix::cmsg_space!(nix::libc::sockaddr_in6);
    let msg = nix::sys::socket::recvmsg::<SockaddrStorage>(
        sock.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg),
        MsgFlags::MSG_DONTWAIT,
    )?;
    if msg.flags.contains(MsgFlags::MSG_TRUNC) {
        return Ok(None);
    }
    let src = msg.address.and_then(|a| {
        if let Some(a) = a.as_sockaddr_in() {
            Some(SocketAddr::V4(SocketAddrV4::new(a.ip(), a.port())))
        } else {
            a.as_sockaddr_in6()
                .map(|a| SocketAddr::V6(SocketAddrV6::new(a.ip(), a.port(), 0, 0)))
        }
    });
    let dst = msg.cmsgs()?.find_map(|c| match c {
        ControlMessageOwned::Ipv4OrigDstAddr(a) => Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
            u16::from_be(a.sin_port),
        ))),
        ControlMessageOwned::Ipv6OrigDstAddr(a) => Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(a.sin6_addr.s6_addr),
            u16::from_be(a.sin6_port),
            0,
            0,
        ))),
        _ => None,
    });
    Ok(src.zip(dst).map(|(src, dst)| (msg.bytes, src, dst)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The model is `proofs/Ownlab/Flows.lean`.
    #[test]
    fn flows_share_ports_as_the_model_says() {
        for line in include_str!("../testdata/flows.txt").lines().skip(2) {
            let mut ports = Ports::default();
            for step in line.split(' ') {
                let w: Vec<&str> = step.split([':', '=']).collect();
                let src = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), w[1].parse().unwrap());
                let port = w[2].parse().unwrap();
                match w[0] {
                    "open" => ports.opened(src, port),
                    _ => ports.closed(src, port),
                }
                assert_eq!(ports.wanted(src).to_string(), w[3], "{step} in {line}");
            }
        }
    }
}
