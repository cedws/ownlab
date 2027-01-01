//! End-to-end test of the uplink: real namespaces, real nftables rules,
//! real TCP and UDP traffic through the egress relay.
//!
//! Three network namespaces, all inside one unprivileged user namespace:
//!
//! - **host**: the supervisor's side. Test servers listen on
//!   203.0.113.0/24, which is routed locally without being an address of
//!   any interface (so the uplink treats it as remote); 192.0.2.1 is the
//!   host's own address (which the uplink must refuse).
//! - **ownlab**: set up like the daemon's (links, firewall, relay).
//! - **instance**: a stand-in for a VM, behind a veth named like a TAP.
//!
//! The test re-executes itself for each namespace (`OWNLAB_EGRESS_STAGE`).
//! Without unprivileged user namespaces or `ip` (which only sets up its
//! fixture namespaces) it is skipped, unless `OWNLAB_REQUIRE_NETNS_TESTS` is set.

use std::io::{BufRead, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use ownlab_net::firewall::{Endpoint, Firewall, Policy, Proto};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const STAGE: &str = "OWNLAB_EGRESS_STAGE";
const DIR: &str = "OWNLAB_EGRESS_DIR";

const HOST_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 5);
const SERVER2: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 6);
const INTRUDER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const LEARNED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const NAMESERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 53);
/// A server on the host's LAN (a private address).
const LAN_SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 5);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 80, 0, 1);
const INSTANCE: Ipv4Addr = Ipv4Addr::new(10, 80, 0, 2);

// IPv6: the host's own address, a public range served locally (like
// 203.0.113.0/24), and the instance's unique local address.
const HOST_IP6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1);
const SERVER6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0xffff, 0, 0, 0, 0, 5);
const INSTANCE6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 2);

fn v6(ip: Ipv6Addr, port: u16) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))
}

// Ports on the servers.
const ECHO: u16 = 8080; // allowed
const CLOSED: u16 = 8081; // allowed, nothing listens
const LEARNED_PORT: u16 = 8083; // allowed through the DNS-learned set
const DENIED: u16 = 9090; // listening, not allowed
const ANY_PORT: u16 = 8090; // allowed to any (public) destination
const UDP_ECHO: u16 = 5353; // allowed
const UDP_DENIED: u16 = 5399; // listening, not allowed
// Allowed, and held in ownlab's namespace by an unconnected wildcard
// socket, the way tailscaled holds its port.
const UDP_HELD: u16 = 41641;

// What the instance asks the stand-in for the daemon's DNS server to do.
const FORGET: &[u8] = b"forget";
const REVOKE: &[u8] = b"revoke";
const RELOAD: &[u8] = b"reload";
const LIMIT: &[u8] = b"limit";
const UNLIMIT: &[u8] = b"unlimit";
/// How many connections the instance's project may have after `LIMIT`.
const CONNECTIONS: u32 = 40;

fn main() -> ExitCode {
    // `RUST_LOG=debug` shows the relay's and the uplink's logs.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let result = match std::env::var(STAGE).as_deref() {
        Ok("ownlab") => stage(Stage::Ownlab),
        Ok("instance") => stage(Stage::Instance),
        _ => return outer(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Clone, Copy)]
enum Stage {
    Ownlab,
    Instance,
}

fn outer() -> ExitCode {
    let required = std::env::var_os("OWNLAB_REQUIRE_NETNS_TESTS").is_some();
    let ready = which("ip").and_then(|()| enter_user_and_net_ns());
    if let Err(e) = ready {
        eprintln!("egress test skipped: {e:#}");
        return if required {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }
    match runtime().block_on(host()) {
        Ok(()) => {
            println!("egress test passed");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("egress test FAILED: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn stage(stage: Stage) -> Result<()> {
    // Still single-threaded: a new network namespace in the same user
    // namespace, where this process is root.
    unshare(rustix::thread::UnshareFlags::NEWNET)?;
    let rt = runtime();
    match stage {
        Stage::Ownlab => rt.block_on(ownlab()),
        Stage::Instance => rt.block_on(instance()),
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

fn which(tool: &str) -> Result<()> {
    std::process::Command::new(tool)
        .arg("-V")
        .output()
        .map(drop)
        .with_context(|| format!("`{tool}` is not available"))
}

fn unshare(flags: rustix::thread::UnshareFlags) -> Result<()> {
    // SAFETY: called before any other thread exists, without FILES.
    unsafe { rustix::thread::unshare_unsafe(flags) }.context("unshare")?;
    Ok(())
}

fn enter_user_and_net_ns() -> Result<()> {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    unshare(rustix::thread::UnshareFlags::NEWUSER | rustix::thread::UnshareFlags::NEWNET)
        .context("unprivileged user namespaces unavailable")?;
    std::fs::write("/proc/self/setgroups", "deny")?;
    std::fs::write("/proc/self/uid_map", format!("0 {uid} 1"))?;
    std::fs::write("/proc/self/gid_map", format!("0 {gid} 1"))?;
    // AppArmor may allow the namespace but not the capabilities in it.
    std::process::Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status()
        .ok()
        .filter(std::process::ExitStatus::success)
        .context("no network privileges in the user namespace")?;
    Ok(())
}

async fn ip(args: &str) -> Result<()> {
    let out = tokio::process::Command::new("ip")
        .args(args.split(' '))
        .output()
        .await?;
    ensure!(
        out.status.success(),
        "ip {args}: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

fn spawn_stage(stage: &str, dir: &Path) -> Result<tokio::process::Child> {
    Ok(tokio::process::Command::new(std::env::current_exe()?)
        .env(STAGE, stage)
        .env(DIR, dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?)
}

/// Pass the child's report through and fail if it did.
async fn finish(mut child: tokio::process::Child, name: &str) -> Result<()> {
    let mut out = String::new();
    child
        .stdout
        .take()
        .expect("piped")
        .read_to_string(&mut out)
        .await?;
    print!("{out}");
    let status = tokio::time::timeout(Duration::from_secs(120), child.wait()).await??;
    ensure!(status.success(), "{name} namespace: {status}");
    Ok(())
}

// ---------------------------------------------------------------- host --

async fn host() -> Result<()> {
    ip("link add wan0 type dummy").await?;
    ip(&format!("addr add {HOST_IP}/24 dev wan0")).await?;
    ip("link set wan0 up").await?;
    // Servers on addresses that are local but belong to no interface. Like
    // a real uplink, the host reaches them all from its own address.
    ip(&format!(
        "route add local 203.0.113.0/24 dev lo src {HOST_IP}"
    ))
    .await?;
    ip(&format!(
        "route add local 192.168.77.0/24 dev lo src {HOST_IP}"
    ))
    .await?;
    // IPv6 likewise, plus a default route, so the host "has IPv6".
    std::fs::write("/proc/sys/net/ipv6/conf/wan0/accept_dad", "0")?;
    ip(&format!("-6 addr add {HOST_IP6}/64 dev wan0")).await?;
    ip(&format!(
        "-6 route add local 2606:4700:ffff::/48 dev lo src {HOST_IP6}"
    ))
    .await?;
    ip("-6 route add default dev wan0").await?;
    // Local routes don't make addresses bindable in IPv6.
    std::fs::write("/proc/sys/net/ipv6/ip_nonlocal_bind", "1")?;

    let dir = std::env::temp_dir().join(format!("ownlab-egress-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let _cleanup = RemoveOnDrop(dir.clone());
    let resolv = dir.join("resolv.conf");
    std::fs::write(&resolv, format!("# host\nnameserver {NAMESERVER}\n"))?;

    for addr in [
        SocketAddrV4::new(SERVER, ECHO),
        SocketAddrV4::new(SERVER, DENIED),
        SocketAddrV4::new(LEARNED, LEARNED_PORT),
        SocketAddrV4::new(HOST_IP, ECHO),
        SocketAddrV4::new(SERVER, ANY_PORT),
        SocketAddrV4::new(LAN_SERVER, ANY_PORT),
        SocketAddrV4::new(LAN_SERVER, ECHO),
    ] {
        tokio::spawn(tcp_echo(TcpListener::bind(addr).await?, ""));
    }
    tokio::spawn(tcp_echo(TcpListener::bind((NAMESERVER, 53)).await?, "dns:"));
    for addr in [
        v6(SERVER6, ECHO),
        v6(SERVER6, DENIED),
        v6(SERVER6, ANY_PORT),
        v6(SERVER6, LEARNED_PORT),
        v6(HOST_IP6, ECHO),
    ] {
        tokio::spawn(tcp_echo(TcpListener::bind(addr).await?, ""));
    }
    {
        let udp6 = UdpSocket::bind(v6(SERVER6, UDP_ECHO)).await?;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, from)) = udp6.recv_from(&mut buf).await {
                let _ = udp6.send_to(&buf[..n], from).await;
            }
        });
    }
    tokio::spawn(udp_server(SERVER, UDP_ECHO)?);
    tokio::spawn(udp_server(SERVER2, UDP_ECHO)?);
    tokio::spawn(udp_server(SERVER, UDP_DENIED)?);
    tokio::spawn(udp_server(SERVER, UDP_HELD)?);
    tokio::spawn(udp_server(NAMESERVER, 53)?);

    let listener = tokio::net::UnixListener::bind(dir.join("uplink.sock"))?;
    tokio::spawn(ownlab_net::uplink::serve(listener, resolv));

    let mut child = spawn_stage("ownlab", &dir)?;
    drop(child.stdin.take());
    finish(child, "ownlab").await
}

struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Echo with a prefix; half-close aware.
async fn tcp_echo(listener: TcpListener, prefix: &'static str) {
    loop {
        let Ok((mut tcp, _)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            if !prefix.is_empty() {
                let _ = tcp.write_all(prefix.as_bytes()).await;
            }
            let (mut r, mut w) = tcp.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
            let _ = w.shutdown().await;
        });
    }
}

/// UDP test server. Replies to `who` with the sender's address. On `poke`
/// it replies `poked`, then has SERVER2 (which the client has contacted)
/// send `late` and INTRUDER (which it hasn't) send `intruder` to the same
/// address. Anything else is echoed.
fn udp_server(ip: Ipv4Addr, port: u16) -> Result<impl Future<Output = ()>> {
    // SO_REUSEADDR, so that a poke can send from another server's address.
    let sock = reusable_udp_socket(SocketAddrV4::new(ip, port))?;
    Ok(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                continue;
            };
            match &buf[..n] {
                b"who" => {
                    let _ = sock.send_to(from.to_string().as_bytes(), from).await;
                }
                b"poke" => {
                    let mut reply = "poked".to_owned();
                    for (ip, msg) in [(SERVER2, "late"), (INTRUDER, "intruder")] {
                        let sent = match reusable_udp_socket(SocketAddrV4::new(ip, UDP_ECHO)) {
                            Ok(s) => s.send_to(msg.as_bytes(), from).await.map(drop),
                            Err(e) => Err(e),
                        };
                        if let Err(e) = sent {
                            reply = format!("poke failed: {ip}: {e}");
                        }
                    }
                    let _ = sock.send_to(reply.as_bytes(), from).await;
                }
                data => {
                    let _ = sock.send_to(data, from).await;
                }
            }
        }
    })
}

// -------------------------------------------------------------- ownlab --

/// Create, replace, and delete TAPs.
async fn taps(links: &ownlab_net::links::Links) -> Result<()> {
    let show = |args: &'static str| async move {
        let out = tokio::process::Command::new("ip")
            .args(args.split(' '))
            .output()
            .await?;
        Ok::<_, anyhow::Error>(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let tap = ownlab_net::links::tap_name("inst", "net");
    let other = ownlab_net::links::tap_name("inst", "other");
    let (gw, vm) = (Ipv4Addr::new(10, 90, 0, 1), Ipv4Addr::new(10, 90, 0, 2));
    let vm6: std::net::Ipv6Addr = "fd00:0:0:1::2".parse()?;
    links.create_tap(&tap, false, gw, vm, Some(vm6)).await?;
    // Creating it again replaces it.
    links.create_tap(&tap, false, gw, vm, Some(vm6)).await?;
    links
        .create_tap(&other, false, gw, Ipv4Addr::new(10, 90, 0, 3), None)
        .await?;
    let link = show("-o addr show").await?;
    ensure!(
        link.contains(&tap) && link.contains("10.90.0.1/32"),
        "no address on the TAP: {link}"
    );
    ensure!(
        link.lines()
            .any(|l| l.contains(&tap) && l.contains("fe80::1/64")),
        "no IPv6 gateway on the TAP: {link}"
    );
    ensure!(
        !link
            .lines()
            .any(|l| l.contains(&other) && l.contains("inet6")),
        "IPv6 on a TAP without an IPv6 address: {link}"
    );
    let routes6 = show("-6 route show").await?;
    ensure!(
        routes6.contains(&format!("{vm6} dev {tap}")),
        "no IPv6 route: {routes6}"
    );
    let routes = show("route show").await?;
    ensure!(
        routes.contains(&format!("{vm} dev {tap}")),
        "no route: {routes}"
    );
    let listing = show("-o link show").await?;
    ensure!(
        listing
            .lines()
            .any(|l| l.contains(&tap) && l.contains('<') && l.contains("UP")),
        "TAP is not up: {listing}"
    );

    links.delete_tap(&other).await;
    ensure!(
        !show("link show").await?.contains(&other),
        "TAP not deleted"
    );
    links.delete_tap("tinothere").await; // deleting nothing is fine
    links.delete_all_taps().await?;
    let remaining = show("link show").await?;
    ensure!(!remaining.contains(&tap), "leftover TAP: {remaining}");
    ensure!(remaining.contains("lo:"), "deleted too much: {remaining}");
    println!("  ok    [ownlab] TAPs are created, replaced, and deleted");
    Ok(())
}

async fn ownlab() -> Result<()> {
    let dir = PathBuf::from(std::env::var_os(DIR).context("no test dir")?);
    let links = ownlab_net::links::Links::new()?;
    links.init().await.context("namespace setup")?;
    taps(&links).await.context("TAP management")?;

    // The instance's "TAP".
    ip("link add titest type veth peer name vinst").await?;
    ip(&format!("addr add {GATEWAY}/32 dev titest")).await?;
    ip("link set titest up").await?;
    ip(&format!("route add {INSTANCE}/32 dev titest")).await?;
    std::fs::write("/proc/sys/net/ipv4/conf/titest/proxy_arp", "1")?;
    std::fs::write("/proc/sys/net/ipv6/conf/titest/accept_dad", "0")?;
    ip("-6 addr add fe80::1/64 dev titest").await?;
    ip(&format!("-6 route add {INSTANCE6}/128 dev titest")).await?;

    let firewall = Firewall::new()?;
    let any_server: ipnet::Ipv4Net = "203.0.113.0/24".parse()?;
    let host_net: ipnet::Ipv4Net = format!("{HOST_IP}/32").parse()?;
    let policy = Policy {
        endpoints: vec![Endpoint {
            tap: "titest".into(),
            ip: INSTANCE,
            ip6: Some(INSTANCE6),
            project: "default".into(),
        }],
        egress: vec![
            (INSTANCE, any_server, Proto::Tcp, ECHO),
            // Within the range above, which the kernel wouldn't take.
            (INSTANCE, "203.0.113.4/30".parse()?, Proto::Tcp, ECHO),
            (INSTANCE, any_server, Proto::Tcp, CLOSED),
            (INSTANCE, any_server, Proto::Udp, UDP_ECHO),
            (INSTANCE, any_server, Proto::Udp, UDP_HELD),
            // Allowed by policy, refused by the uplink.
            (INSTANCE, host_net, Proto::Tcp, ECHO),
            // A private range named explicitly.
            (INSTANCE, "192.168.77.0/24".parse()?, Proto::Tcp, ECHO),
        ],
        egress_any: vec![(INSTANCE, Proto::Tcp, ANY_PORT)],
        egress6: vec![
            (INSTANCE6, "2606:4700:ffff::/48".parse()?, Proto::Tcp, ECHO),
            (
                INSTANCE6,
                "2606:4700:ffff::/48".parse()?,
                Proto::Udp,
                UDP_ECHO,
            ),
            // Allowed by policy, refused by the uplink.
            (
                INSTANCE6,
                format!("{HOST_IP6}/128").parse()?,
                Proto::Tcp,
                ECHO,
            ),
        ],
        egress_any6: vec![(INSTANCE6, Proto::Tcp, ANY_PORT)],
        hosts: vec![(INSTANCE, "learned.example".into(), Proto::Tcp, LEARNED_PORT)],
        ..Policy::default()
    };
    // The instance resolves the name before any rule allows it (nothing
    // is installed), then the rule is added: the address it cached must
    // be allowed without another lookup.
    let before = Policy {
        hosts: Vec::new(),
        ..policy.clone()
    };
    firewall.apply(&before).await.context("firewall")?;
    firewall.limit_connections().await?;
    firewall
        .learn_egress(INSTANCE, "learned.example", &[(LEARNED.into(), 60)])
        .await?;
    firewall
        .apply(&policy)
        .await
        .context("reapplying the firewall")?;

    ownlab_net::egress::start(
        ownlab_net::uplink::Uplink::new(dir.join("uplink.sock")),
        &links,
        firewall.owners(),
    )
    .await
    .context("starting the relay")?;
    let uplink = ownlab_net::uplink::Uplink::new(dir.join("uplink.sock"));
    ensure!(uplink.has_ipv6().await, "the host's IPv6 route isn't seen");
    links.set_ipv6_egress(true).await?;
    // An AAAA answer for a name a rule allows, twice: the second one renews
    // the first.
    for _ in 0..2 {
        firewall
            .learn_egress(INSTANCE, "learned.example", &[(SERVER6.into(), 60)])
            .await?;
    }

    // Stand-in for the daemon's DNS server: a plain wildcard bind of port
    // 53, which relayed DNS flows (to port 53 elsewhere) must not trip over.
    // It also changes the policy when asked to.
    let dns = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 53)).await?;
    // Like tailscaled's socket.
    let _held = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, UDP_HELD)).await?;
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = dns.recv_from(&mut buf).await {
            match &buf[..n] {
                // Forget what was learned: rules without endpoints do.
                FORGET => {
                    firewall.apply(&Policy::default()).await.expect("no rules");
                    firewall.apply(&policy).await.expect("rules");
                }
                RELOAD => firewall.apply(&policy).await.expect("rules"),
                LIMIT => firewall
                    .limit_connections_to(CONNECTIONS)
                    .await
                    .expect("limit"),
                UNLIMIT => firewall.limit_connections().await.expect("limit"),
                REVOKE => {
                    let revoked = Policy {
                        endpoints: policy.endpoints.clone(),
                        ..Policy::default()
                    };
                    firewall.apply(&revoked).await.expect("fewer rules");
                }
                _ => {}
            }
            let mut reply = b"gateway:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = dns.send_to(&reply, from).await;
        }
    });

    // Start the instance and hand it its end of the veth.
    let mut child = spawn_stage("instance", &dir)?;
    let mut stdout = tokio::io::BufReader::new(child.stdout.take().expect("piped"));
    let mut line = String::new();
    tokio::io::AsyncBufReadExt::read_line(&mut stdout, &mut line).await?;
    let pid = line
        .trim()
        .strip_prefix("ready ")
        .context("instance not ready")?;
    ip(&format!("link set vinst netns {pid}")).await?;
    let mut stdin = child.stdin.take().expect("piped");
    stdin.write_all(b"go\n").await?;
    child.stdout = Some(stdout.into_inner());
    finish(child, "instance").await?;

    let mut checks = Checks::new("ownlab");
    checks
        .run("own TCP to any destination", async {
            echo_tcp(SocketAddrV4::new(SERVER, DENIED), b"self").await
        })
        .await;
    checks
        .run("own TCP to the host's address is refused", async {
            refused_tcp(SocketAddrV4::new(HOST_IP, ECHO)).await
        })
        .await;
    checks
        .run("DNS over UDP goes to the host's resolver", async {
            let sock = UdpSocket::bind("0.0.0.0:0").await?;
            let upstream = SocketAddrV4::new(ownlab_net::UPSTREAM_DNS_IP, 53);
            sock.connect(upstream).await?;
            sock.send(b"query").await?;
            let mut buf = [0u8; 64];
            let n = sock.recv(&mut buf).await?;
            ensure!(
                &buf[..n] == b"query",
                "got {:?}",
                String::from_utf8_lossy(&buf[..n])
            );
            Ok(())
        })
        .await;
    checks
        .run("own UDP: one socket, two peers, one host port", async {
            let sock = UdpSocket::bind("0.0.0.0:0").await?;
            let mut seen = Vec::new();
            for server in [SERVER, SERVER2] {
                let to = SocketAddrV4::new(server, UDP_ECHO);
                sock.send_to(b"who", to).await?;
                let mut buf = [0u8; 64];
                let (n, from) =
                    tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                        .await??;
                ensure!(from == SocketAddr::V4(to), "reply from {from}");
                seen.push(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
            ensure!(seen[0] == seen[1], "seen as {seen:?}");
            Ok(())
        })
        .await;
    checks
        .run("own UDP: 200 short flows (like DNS lookups)", async {
            let upstream = SocketAddrV4::new(ownlab_net::UPSTREAM_DNS_IP, 53);
            for i in 0..200 {
                let sock = UdpSocket::bind("0.0.0.0:0").await?;
                sock.connect(upstream).await?;
                let msg = format!("q{i}");
                sock.send(msg.as_bytes()).await?;
                let mut buf = [0u8; 64];
                let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
                    .await
                    .with_context(|| format!("query {i}"))??;
                ensure!(
                    buf[..n] == *msg.as_bytes(),
                    "query {i}: got {:?}",
                    &buf[..n]
                );
            }
            Ok(())
        })
        .await;
    checks
        .run("own UDP to a port a local socket holds", async {
            udp_echo(SocketAddrV4::new(SERVER, UDP_HELD)).await
        })
        .await;
    checks
        .run("DNS over TCP goes to the host's resolver", async {
            let mut tcp =
                TcpStream::connect(SocketAddrV4::new(ownlab_net::UPSTREAM_DNS_IP, 53)).await?;
            tcp.write_all(b"query").await?;
            tcp.shutdown().await?;
            let mut out = String::new();
            tcp.read_to_string(&mut out).await?;
            ensure!(out == "dns:query", "got {out:?}");
            Ok(())
        })
        .await;
    checks.finish()
}

// ------------------------------------------------------------ instance --

async fn instance() -> Result<()> {
    {
        let mut out = std::io::stdout();
        writeln!(out, "ready {}", std::process::id())?;
        out.flush()?;
        let mut go = String::new();
        std::io::stdin().lock().read_line(&mut go)?;
    }
    ip("link set lo up").await?;
    ip(&format!("addr add {INSTANCE}/24 dev vinst")).await?;
    ip("link set vinst up").await?;
    ip(&format!("route add default via {GATEWAY}")).await?;
    std::fs::write("/proc/sys/net/ipv6/conf/vinst/accept_dad", "0")?;
    ip(&format!("-6 addr add {INSTANCE6}/128 dev vinst")).await?;
    ip("-6 route add default via fe80::1 dev vinst").await?;

    let mut checks = Checks::new("instance");
    checks
        .run("TCP echo through an egress rule", async {
            echo_tcp(SocketAddrV4::new(SERVER, ECHO), b"hello").await
        })
        .await;
    checks
        .run("TCP: 16 MiB both ways, intact", async {
            bulk_tcp(SocketAddrV4::new(SERVER, ECHO), 16 << 20).await
        })
        .await;
    checks
        .run("TCP through a DNS-learned egress entry", async {
            echo_tcp(SocketAddrV4::new(LEARNED, LEARNED_PORT), b"learned").await
        })
        .await;
    checks
        .run("TCP without an egress rule is refused", async {
            denied_tcp(SocketAddrV4::new(SERVER, DENIED)).await
        })
        .await;
    checks
        .run("TCP to any destination reaches public servers", async {
            echo_tcp(SocketAddrV4::new(SERVER, ANY_PORT), b"any").await
        })
        .await;
    checks
        .run("TCP to any destination excludes the host's LAN", async {
            denied_tcp(SocketAddrV4::new(LAN_SERVER, ANY_PORT)).await
        })
        .await;
    checks
        .run("TCP to an explicitly allowed LAN range", async {
            echo_tcp(SocketAddrV4::new(LAN_SERVER, ECHO), b"lan").await
        })
        .await;
    checks
        .run("TCP to the host's own address is reset", async {
            refused_tcp(SocketAddrV4::new(HOST_IP, ECHO)).await
        })
        .await;
    checks
        .run("TCP to a closed port is reset", async {
            refused_tcp(SocketAddrV4::new(SERVER, CLOSED)).await
        })
        .await;
    checks.run("UDP echo and NAT behaviour", udp_checks()).await;
    checks
        .run("IPv6: TCP echo through an egress rule", async {
            echo_tcp(v6(SERVER6, ECHO), b"hello6").await
        })
        .await;
    checks
        .run("IPv6: TCP through a DNS-learned (AAAA) entry", async {
            echo_tcp(v6(SERVER6, LEARNED_PORT), b"learned6").await
        })
        .await;
    checks
        .run("IPv6: TCP without an egress rule is refused", async {
            denied_tcp(v6(SERVER6, DENIED)).await
        })
        .await;
    checks
        .run(
            "IPv6: TCP to any destination reaches public servers",
            async { echo_tcp(v6(SERVER6, ANY_PORT), b"any6").await },
        )
        .await;
    checks
        .run("IPv6: TCP to the host's own address is reset", async {
            refused_tcp(v6(HOST_IP6, ECHO)).await
        })
        .await;
    checks
        .run("IPv6: UDP echo", async {
            let sock = UdpSocket::bind("[::]:0").await?;
            sock.connect(v6(SERVER6, UDP_ECHO)).await?;
            sock.send(b"udp6").await?;
            let mut buf = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await??;
            ensure!(&buf[..n] == b"udp6", "got {:?}", &buf[..n]);
            Ok(())
        })
        .await;
    checks
        .run(
            "UDP to a port a local socket holds (like tailscaled's)",
            async { udp_echo(SocketAddrV4::new(SERVER, UDP_HELD)).await },
        )
        .await;
    checks
        .run("UDP without an egress rule is dropped", async {
            let sock = UdpSocket::bind("0.0.0.0:0").await?;
            sock.send_to(b"hi", SocketAddrV4::new(SERVER, UDP_DENIED))
                .await?;
            let mut buf = [0u8; 64];
            let r = tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf)).await;
            ensure!(r.is_err(), "got a reply: {r:?}");
            Ok(())
        })
        .await;
    checks
        .run("DNS on the gateway still reaches the daemon", async {
            ask_gateway(b"q").await
        })
        .await;
    checks
        .run("a project can't fill the connection table", async {
            let gateway = UdpSocket::bind("0.0.0.0:0").await?;
            gateway.connect((GATEWAY, 53)).await?;
            ask(&gateway, LIMIT).await?;
            // One that is never answered counts once, however much it sends.
            let silent = UdpSocket::bind("0.0.0.0:0").await?;
            silent.connect(("203.0.113.99", UDP_ECHO)).await?;
            for i in 0..400 {
                let _ = silent.send(b"anyone?").await;
                if i % 20 == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            let mut open = Vec::new();
            for _ in 0..CONNECTIONS / 2 {
                let sock = UdpSocket::bind("0.0.0.0:0").await?;
                sock.connect((GATEWAY, 53)).await?;
                ask(&sock, b"q").await.context("below the limit")?;
                open.push(sock);
            }
            // A change of the policy doesn't start over.
            ask(&gateway, RELOAD).await?;
            let mut answered = open.len();
            for _ in 0..CONNECTIONS {
                let sock = UdpSocket::bind("0.0.0.0:0").await?;
                sock.connect((GATEWAY, 53)).await?;
                sock.send(b"q").await?;
                let mut buf = [0; 64];
                let reply = tokio::time::timeout(Duration::from_millis(60), sock.recv(&mut buf));
                answered += usize::from(reply.await.is_ok());
                open.push(sock);
            }
            let most = CONNECTIONS as usize;
            ensure!(
                (most - 2..=most).contains(&answered),
                "{answered} connections with a limit of {most}"
            );
            ensure!(
                echo_tcp(v6(SERVER6, ECHO), b"six").await.is_ok(),
                "IPv6 is counted on its own"
            );
            // Those that it has go on.
            ask(&open[0], b"q").await.context("an open connection")?;
            ask(&gateway, UNLIMIT).await?;
            ask_gateway(b"q").await
        })
        .await;
    checks
        .run("open connections last as long as their rules", async {
            let ruled = SocketAddr::from((SERVER, ECHO));
            let learned = SocketAddr::from((LEARNED, LEARNED_PORT));
            let ruled6 = v6(SERVER6, ECHO);
            let mut open = Vec::new();
            for to in [ruled, learned, ruled6] {
                open.push(TcpStream::connect(to).await?);
            }
            for tcp in &mut open {
                ping(tcp).await.context("while allowed")?;
            }
            // A learned address expiring only stops new connections.
            ask_gateway(FORGET).await?;
            for tcp in &mut open {
                ping(tcp).await.context("after the address expired")?;
            }
            denied_tcp(learned).await?;
            ask_gateway(REVOKE).await?;
            for tcp in &mut open {
                let to = tcp.peer_addr()?;
                ensure!(ping(tcp).await.is_err(), "still connected to {to}");
            }
            Ok(())
        })
        .await;
    checks.finish()
}

/// Send the daemon's stand-in a message.
async fn ask_gateway(msg: &[u8]) -> Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect((GATEWAY, 53)).await?;
    ask(&sock, msg).await
}

/// The same, on a connection there is.
async fn ask(sock: &UdpSocket, msg: &[u8]) -> Result<()> {
    sock.send(msg).await?;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await??;
    let reply = &buf[..n];
    ensure!(
        reply.strip_prefix(b"gateway:") == Some(msg),
        "got {reply:?}"
    );
    Ok(())
}

/// A few bytes there and back on an open connection to an echo server.
async fn ping(tcp: &mut TcpStream) -> Result<()> {
    tcp.write_all(b"ping").await?;
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut buf)).await??;
    Ok(())
}

async fn udp_checks() -> Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let mut buf = vec![0u8; 65536];
    let mut ask = async |to: SocketAddrV4, msg: &[u8]| -> Result<(String, SocketAddr)> {
        sock.send_to(msg, to).await?;
        let (n, from) =
            tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await??;
        Ok((String::from_utf8_lossy(&buf[..n]).into_owned(), from))
    };
    let one = SocketAddrV4::new(SERVER, UDP_ECHO);
    let two = SocketAddrV4::new(SERVER2, UDP_ECHO);

    // Replies come from the address the instance sent to.
    let (seen_by_one, from) = ask(one, b"who").await.context("first datagram")?;
    ensure!(from == SocketAddr::V4(one), "reply from {from}");
    // Later datagrams take the flow's reply socket: still answered.
    for i in 0..20 {
        let msg = format!("datagram {i}");
        let (echo, _) = ask(one, msg.as_bytes())
            .await
            .with_context(|| format!("datagram {i}"))?;
        ensure!(echo == msg, "datagram {i}: got {echo:?}");
    }
    // A large datagram arrives whole.
    let big = vec![b'x'; 60_000];
    let (echo, _) = ask(one, &big).await.context("large datagram")?;
    ensure!(
        echo.len() == big.len(),
        "60000-byte datagram came back as {}",
        echo.len()
    );

    // Endpoint-independent mapping: both servers see the same host port.
    let (seen_by_two, from) = ask(two, b"who").await.context("second server")?;
    ensure!(from == SocketAddr::V4(two), "reply from {from}");
    let port = |s: &str| s.rsplit(':').next().map(str::to_owned);
    ensure!(
        port(&seen_by_one) == port(&seen_by_two),
        "host ports differ: {seen_by_one} vs {seen_by_two}"
    );

    // Address-and-port-dependent filtering: SERVER2 (contacted) gets
    // through, INTRUDER (never contacted) doesn't.
    sock.send_to(b"poke", one).await?;
    let mut got = Vec::new();
    while let Ok(r) = tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf)).await {
        let (n, from) = r?;
        got.push((String::from_utf8_lossy(&buf[..n]).into_owned(), from));
    }
    let expected = vec![
        ("poked".to_owned(), SocketAddr::V4(one)),
        ("late".to_owned(), SocketAddr::V4(two)),
    ];
    let mut sorted = got.clone();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut want = expected.clone();
    want.sort_by(|a, b| a.0.cmp(&b.0));
    ensure!(sorted == want, "after poke got {got:?}");
    Ok(())
}

// -------------------------------------------------------------- checks --

/// A UDP socket other sockets can share the address with (`SO_REUSEADDR`).
fn reusable_udp_socket(addr: SocketAddrV4) -> std::io::Result<UdpSocket> {
    let fd = rustix::net::socket_with(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::DGRAM,
        rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
        None,
    )?;
    rustix::net::sockopt::set_socket_reuseaddr(&fd, true)?;
    rustix::net::bind(&fd, &SocketAddr::V4(addr))?;
    UdpSocket::from_std(fd.into())
}

/// One datagram there and back, answered from the address it was sent to.
async fn udp_echo(dst: SocketAddrV4) -> Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(b"ping", dst).await?;
    let mut buf = [0u8; 64];
    let (n, from) =
        tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await??;
    ensure!(from == SocketAddr::V4(dst), "reply from {from}");
    ensure!(&buf[..n] == b"ping", "got {:?}", &buf[..n]);
    Ok(())
}

async fn echo_tcp(dst: impl Into<SocketAddr>, msg: &[u8]) -> Result<()> {
    let dst: SocketAddr = dst.into();
    let mut tcp = TcpStream::connect(dst).await?;
    tcp.write_all(msg).await?;
    // Half-close: the server sees EOF, answers, and closes.
    tcp.shutdown().await?;
    let mut out = Vec::new();
    tcp.read_to_end(&mut out).await?;
    ensure!(out == msg, "got {:?}", String::from_utf8_lossy(&out));
    Ok(())
}

async fn bulk_tcp(dst: impl Into<SocketAddr>, len: usize) -> Result<()> {
    let dst: SocketAddr = dst.into();
    let tcp = TcpStream::connect(dst).await?;
    let (mut r, mut w) = tcp.into_split();
    let data: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let expected = data.clone();
    let started = std::time::Instant::now();
    let writer = tokio::spawn(async move {
        w.write_all(&data).await?;
        w.shutdown().await
    });
    let mut out = Vec::with_capacity(len);
    r.read_to_end(&mut out).await?;
    writer.await??;
    ensure!(out.len() == len, "got {} of {len} bytes", out.len());
    ensure!(out == expected, "data corrupted");
    let secs = started.elapsed().as_secs_f64();
    println!(
        "    ({} MiB echoed in {secs:.2}s, {:.0} MiB/s each way)",
        len >> 20,
        f64::from(u32::try_from(len >> 20).unwrap()) / secs
    );
    Ok(())
}

/// The connection is accepted by the relay, then reset (or closed) without
/// data: the uplink couldn't or wouldn't connect.
async fn refused_tcp(dst: impl Into<SocketAddr>) -> Result<()> {
    let dst: SocketAddr = dst.into();
    let mut tcp = match TcpStream::connect(dst).await {
        Ok(tcp) => tcp,
        // On a busy machine the reset can arrive before `connect` returns.
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let _ = tcp.write_all(b"x").await;
    let mut buf = [0u8; 16];
    match tcp.read(&mut buf).await {
        Ok(0) | Err(_) => Ok(()),
        Ok(n) => bail!("got data: {:?}", &buf[..n]),
    }
}

/// No connection at all: the firewall answers the SYN with a reset (the
/// server is listening, so a connection would mean the SYN got through).
async fn denied_tcp(dst: impl Into<SocketAddr>) -> Result<()> {
    let dst: SocketAddr = dst.into();
    match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(dst)).await {
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => Ok(()),
        Err(_) => bail!("connect timed out instead of being refused"),
        Ok(r) => bail!("connect returned {r:?}"),
    }
}

struct Checks {
    namespace: &'static str,
    failed: usize,
}

impl Checks {
    fn new(namespace: &'static str) -> Self {
        Self {
            namespace,
            failed: 0,
        }
    }

    async fn run(&mut self, name: &str, check: impl Future<Output = Result<()>>) {
        let r = tokio::time::timeout(Duration::from_secs(30), check)
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("timed out")));
        match r {
            Ok(()) => println!("  ok    [{}] {name}", self.namespace),
            Err(e) => {
                self.failed += 1;
                println!("  FAIL  [{}] {name}: {e:#}", self.namespace);
            }
        }
    }

    fn finish(self) -> Result<()> {
        ensure!(self.failed == 0, "{} check(s) failed", self.failed);
        Ok(())
    }
}
