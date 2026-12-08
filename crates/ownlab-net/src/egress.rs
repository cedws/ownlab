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
//! the client gets a reset.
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
use std::io::{self, Write as _};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrIn, setsockopt, sockopt};
use rustix::net::{AddressFamily, SocketFlags, SocketType};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use crate::uplink::Uplink;
use crate::{RELAY_IP, UPLINK, UPLINK_IP};

/// The relay's end of the link.
const RELAY_IF: &str = "relay0";
/// Port of the TCP and UDP listeners on 127.0.0.1.
const PORT: u16 = 15001;
/// Firewall mark of diverted packets, and the routing table that delivers
/// them locally.
const MARK: u32 = 0x6f6c;
/// Concurrent TCP connections.
const MAX_TCP: usize = 4096;
/// Concurrent UDP flows (each holds two file descriptors).
const MAX_UDP: usize = 4096;
/// UDP flows end after this long without traffic...
const UDP_IDLE: Duration = Duration::from_secs(180);
/// ...or this long for DNS, where each query usually has its own flow.
const DNS_IDLE: Duration = Duration::from_secs(10);
/// Datagrams relayed per wakeup before giving other flows a turn.
const BATCH: usize = 64;

/// Start the relay and connect the calling thread's network namespace to
/// it: afterwards [`UPLINK`] holds the default route. Runs until the
/// process exits. `ip` and `nft` are the tools' paths.
pub async fn start(uplink: Uplink, ip: &Path, nft: &Path) -> Result<()> {
    let ns_pid = std::process::id();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let tools = (ip.to_owned(), nft.to_owned());
    std::thread::Builder::new()
        .name("egress-relay".into())
        .spawn(move || {
            let (ip, nft) = tools;
            match setup(&ip, &nft, ns_pid, uplink) {
                Ok((rt, relay)) => {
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

    let (addr, relay, src) = (
        format!("{UPLINK_IP}/30"),
        RELAY_IP.to_string(),
        UPLINK_IP.to_string(),
    );
    for args in [
        &["addr", "add", &addr, "dev", UPLINK][..],
        &["link", "set", UPLINK, "up"],
        &[
            "route", "replace", "default", "via", &relay, "dev", UPLINK, "src", &src,
        ],
    ] {
        crate::run(ip, args).await?;
    }
    Ok(())
}

/// On the relay's thread: enter a new network namespace, link it to the
/// namespace of `ns_pid`, divert everything arriving to the listeners.
fn setup(
    ip: &Path,
    nft: &Path,
    ns_pid: u32,
    uplink: Uplink,
) -> Result<(tokio::runtime::Runtime, Relay)> {
    // SAFETY: a new network namespace only affects this thread (and what it
    // spawns); FILES is not among the flags.
    unsafe { rustix::thread::unshare_unsafe(rustix::thread::UnshareFlags::NEWNET) }
        .context("creating the relay's network namespace")?;
    // Commands started from this thread run in its namespace.
    let ip = |args: &[&str]| command(ip, args, None);
    ip(&["link", "set", "lo", "up"])?;
    ip(&[
        "link",
        "add",
        RELAY_IF,
        "type",
        "veth",
        "peer",
        "name",
        UPLINK,
        "netns",
        &ns_pid.to_string(),
    ])?;
    ip(&["addr", "add", &format!("{RELAY_IP}/30"), "dev", RELAY_IF])?;
    ip(&["link", "set", RELAY_IF, "up"])?;
    // Replies to every client (instances, ownlab itself) go back over the link.
    ip(&["route", "add", "default", "via", &UPLINK_IP.to_string()])?;
    let mark = format!("0x{MARK:x}");
    ip(&["rule", "add", "fwmark", &mark, "lookup", &mark])?;
    ip(&[
        "route",
        "add",
        "local",
        "0.0.0.0/0",
        "dev",
        "lo",
        "table",
        &mark,
    ])?;
    command(
        nft,
        &["-f", "-"],
        Some(&format!(
            "table ip relay {{
  chain prerouting {{
    type filter hook prerouting priority mangle; policy accept;
    # Later packets of a flow belong to its socket.
    meta l4proto {{ tcp, udp }} socket transparent 1 meta mark set {mark} accept
    iifname \"{RELAY_IF}\" meta l4proto tcp tproxy to 127.0.0.1:{PORT} meta mark set {mark} accept
    iifname \"{RELAY_IF}\" meta l4proto udp tproxy to 127.0.0.1:{PORT} meta mark set {mark} accept
  }}
}}
"
        )),
    )?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let relay = {
        let _guard = rt.enter();
        Relay::bind(uplink)?
    };
    Ok((rt, relay))
}

fn command(program: &Path, args: &[&str], stdin: Option<&str>) -> Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", program.display()))?;
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(input.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    anyhow::ensure!(
        out.status.success(),
        "{} {}: {}",
        program.display(),
        args.join(" "),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// The relay's listeners.
#[derive(Debug)]
struct Relay {
    tcp: TcpListener,
    udp: UdpSocket,
    uplink: Uplink,
}

impl Relay {
    /// Bind the listeners on `127.0.0.1:`[`PORT`]. Must be called within a
    /// Tokio runtime.
    fn bind(uplink: Uplink) -> io::Result<Self> {
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT);
        Ok(Self {
            tcp: tcp_listener(addr)?,
            udp: udp_listener(addr)?,
            uplink,
        })
    }

    /// Relay flows until dropped.
    async fn run(self) {
        let udp = Arc::new(Udp {
            uplink: self.uplink.clone(),
            flows: Mutex::default(),
            ports: Mutex::default(),
        });
        tokio::join!(tcp_loop(self.tcp, self.uplink), udp.run(self.udp));
    }
}

fn socket(ty: SocketType) -> io::Result<OwnedFd> {
    Ok(rustix::net::socket_with(
        AddressFamily::INET,
        ty,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?)
}

/// A socket that may use addresses that aren't local (needs
/// `CAP_NET_ADMIN` in the namespace).
fn transparent(ty: SocketType) -> io::Result<OwnedFd> {
    let fd = socket(ty)?;
    setsockopt(&fd, sockopt::IpTransparent, &true)?;
    Ok(fd)
}

fn tcp_listener(addr: SocketAddrV4) -> io::Result<TcpListener> {
    let fd = transparent(SocketType::STREAM)?;
    rustix::net::sockopt::set_socket_reuseaddr(&fd, true)?;
    rustix::net::bind(&fd, &SocketAddr::V4(addr))?;
    rustix::net::listen(&fd, 1024)?;
    TcpListener::from_std(fd.into())
}

fn udp_listener(addr: SocketAddrV4) -> io::Result<UdpSocket> {
    let fd = transparent(SocketType::DGRAM)?;
    setsockopt(&fd, sockopt::Ipv4OrigDstAddr, &true)?;
    rustix::net::bind(&fd, &SocketAddr::V4(addr))?;
    UdpSocket::from_std(fd.into())
}

/// The namespace's end of a UDP flow: sends as `local`, to `peer` only.
fn reply_socket(local: SocketAddrV4, peer: SocketAddrV4) -> io::Result<UdpSocket> {
    let fd = transparent(SocketType::DGRAM)?;
    // Other sources' flows to the same destination bind the same address.
    rustix::net::sockopt::set_socket_reuseaddr(&fd, true)?;
    rustix::net::bind(&fd, &SocketAddr::V4(local))?;
    rustix::net::connect(&fd, &SocketAddr::V4(peer))?;
    UdpSocket::from_std(fd.into())
}

async fn tcp_loop(listener: TcpListener, uplink: Uplink) {
    let limit = Arc::new(Semaphore::new(MAX_TCP));
    loop {
        let client = match listener.accept().await {
            Ok((client, _)) => client,
            Err(e) => {
                // E.g. out of file descriptors: back off instead of spinning.
                tracing::warn!("egress: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
            tracing::warn!("egress: too many TCP connections");
            reset(&client);
            continue;
        };
        // The address the client connected to: TPROXY doesn't rewrite it.
        let Ok(SocketAddr::V4(dst)) = client.local_addr() else {
            continue;
        };
        let uplink = uplink.clone();
        tokio::spawn(async move {
            let _permit = permit;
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
    let _ = tokio::io::copy_bidirectional(&mut client, &mut host).await;
}

/// Close with RST, as a refused connection would.
fn reset(tcp: &TcpStream) {
    let _ = rustix::net::sockopt::set_socket_linger(tcp, Some(Duration::ZERO));
}

type FlowKey = (SocketAddrV4, SocketAddrV4);

struct Udp {
    uplink: Uplink,
    /// Host sockets of live flows, by (source, destination).
    flows: Mutex<HashMap<FlowKey, Arc<UdpSocket>>>,
    /// Host port of each source and its number of live flows.
    ports: Mutex<HashMap<SocketAddrV4, (u16, usize)>>,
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
        src: SocketAddrV4,
        dst: SocketAddrV4,
    ) -> io::Result<Arc<UdpSocket>> {
        if lock(&self.flows).len() >= MAX_UDP {
            return Err(io::Error::other("too many UDP flows"));
        }
        let port = lock(&self.ports).get(&src).map_or(0, |p| p.0);
        let host = Arc::new(self.uplink.udp(dst, port).await?);
        let port = host.local_addr()?.port();
        let reply = reply_socket(dst, src)?;
        {
            let mut ports = lock(&self.ports);
            let entry = ports.entry(src).or_insert((port, 0));
            if entry.0 != port {
                *entry = (port, 0);
            }
            entry.1 += 1;
        }
        tracing::debug!(%src, %dst, host_port = port, "egress: new UDP flow");
        lock(&self.flows).insert((src, dst), Arc::clone(&host));
        tokio::spawn(Arc::clone(self).pump(src, dst, Arc::clone(&host), reply, port));
        Ok(host)
    }

    /// Relay one flow both ways until it goes idle.
    async fn pump(
        self: Arc<Self>,
        src: SocketAddrV4,
        dst: SocketAddrV4,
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
        let mut ports = lock(&self.ports);
        if let Some(entry) = ports.get_mut(&src)
            && entry.0 == port
        {
            entry.1 -= 1;
            if entry.1 == 0 {
                ports.remove(&src);
            }
        }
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
) -> io::Result<Option<(usize, SocketAddrV4, SocketAddrV4)>> {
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
) -> io::Result<Option<(usize, SocketAddrV4, SocketAddrV4)>> {
    let mut iov = [io::IoSliceMut::new(buf)];
    let mut cmsg = nix::cmsg_space!(nix::libc::sockaddr_in);
    let msg = nix::sys::socket::recvmsg::<SockaddrIn>(
        sock.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg),
        MsgFlags::MSG_DONTWAIT,
    )?;
    if msg.flags.contains(MsgFlags::MSG_TRUNC) {
        return Ok(None);
    }
    let src = msg.address.map(|a| SocketAddrV4::new(a.ip(), a.port()));
    let dst = msg.cmsgs()?.find_map(|c| match c {
        ControlMessageOwned::Ipv4OrigDstAddr(a) => Some(SocketAddrV4::new(
            Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
            u16::from_be(a.sin_port),
        )),
        _ => None,
    });
    Ok(src.zip(dst).map(|(src, dst)| (msg.bytes, src, dst)))
}
