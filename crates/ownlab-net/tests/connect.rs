//! End-to-end test of asking about connections from and to the tailnet
//! ([`ownlab_net::tailnet`]): real namespaces, real nftables rules, real
//! packets held in the kernel.
//!
//! Three network namespaces inside one unprivileged user namespace: ownlab's
//! (this process), and one each for a tailnet device and an instance, behind
//! veths named like tailscaled's interface and a TAP. The test re-executes
//! itself for those two (`OWNLAB_CONNECT_STAGE`), and tells them what to do
//! over their stdin. Skipped like `tests/egress.rs`.

use std::io::{BufRead as _, BufReader, ErrorKind, Write as _};
use std::net::{Ipv6Addr, SocketAddr};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use ownlab_net::firewall::{Endpoint, Firewall, Policy, Proto};
use ownlab_net::tailnet::{self, Direction, Flow};
use rustix::thread::UnshareFlags;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const STAGE: &str = "OWNLAB_CONNECT_STAGE";
const DEVICE: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 2);
const NODE: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 1);
const INSTANCE: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 2);
const GATEWAY: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 1);
const DEVICE_MAC: &str = "02:00:00:00:00:02";
const NODE_MAC: &str = "02:00:00:00:00:01";
const WEB: u16 = 80;
/// Nobody is allowed to connect.
const REFUSED: u16 = 81;
const UDP: u16 = 53;
const RECHECK: Duration = Duration::from_secs(1);
/// How long to wait before a connection counts as refused.
const PATIENCE: Duration = Duration::from_millis(700);

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let result = match std::env::var(STAGE).as_deref() {
        Ok("device") => stage(device()),
        Ok("instance") => stage(instance()),
        _ => {
            if let Err(e) = enter() {
                eprintln!("connect test skipped: {e:#}");
                return match std::env::var_os("OWNLAB_REQUIRE_NETNS_TESTS") {
                    Some(_) => ExitCode::FAILURE,
                    None => ExitCode::SUCCESS,
                };
            }
            runtime().block_on(ownlab())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("connect test FAILED: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

fn unshare(flags: UnshareFlags) -> Result<()> {
    // SAFETY: called before any other thread exists, without FILES.
    unsafe { rustix::thread::unshare_unsafe(flags) }.context("unshare")
}

fn enter() -> Result<()> {
    let (uid, gid) = (rustix::process::getuid(), rustix::process::getgid());
    unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNET)?;
    std::fs::write("/proc/self/setgroups", "deny")?;
    std::fs::write("/proc/self/uid_map", format!("0 {} 1", uid.as_raw()))?;
    std::fs::write("/proc/self/gid_map", format!("0 {} 1", gid.as_raw()))?;
    ip("link set lo up")
}

fn ip(args: &str) -> Result<()> {
    let out = Command::new("ip").args(args.split(' ')).output()?;
    let err = String::from_utf8_lossy(&out.stderr);
    ensure!(out.status.success(), "ip {args}: {}", err.trim());
    Ok(())
}

/// Run a stand-in in a namespace of its own, once its interface is there.
fn stage(run: impl Future<Output = Result<()>>) -> Result<()> {
    unshare(UnshareFlags::NEWNET)?;
    println!("ready");
    std::io::stdin().lock().read_line(&mut String::new())?;
    runtime().block_on(run)
}

struct Peer {
    // Closing its stdin ends it.
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    child: Child,
}

impl Peer {
    fn start(stage: &str) -> Result<Self> {
        let mut child = Command::new(std::env::current_exe()?)
            .env(STAGE, stage)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut me = Self {
            stdin: child.stdin.take().expect("piped"),
            stdout: BufReader::new(child.stdout.take().expect("piped")),
            child,
        };
        ensure!(me.line()? == "ready", "{stage} didn't start");
        Ok(me)
    }

    fn line(&mut self) -> Result<String> {
        let mut s = String::new();
        self.stdout.read_line(&mut s)?;
        Ok(s.trim().to_owned())
    }

    fn ask(&mut self, what: &str) -> Result<String> {
        writeln!(self.stdin, "{what}")?;
        self.line()
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ------------------------------------------------------------ stand-ins --

async fn instance() -> Result<()> {
    std::fs::write("/proc/sys/net/ipv6/conf/i0/accept_dad", "0")?;
    ip(&format!("addr add {INSTANCE}/64 dev i0"))?;
    ip("link set i0 up")?;
    ip(&format!("-6 route add default via {GATEWAY}"))?;
    serve(INSTANCE).await?;
    println!("up");
    commands(INSTANCE, DEVICE).await
}

async fn device() -> Result<()> {
    std::fs::write("/proc/sys/net/ipv6/conf/d0/accept_dad", "0")?;
    ip(&format!("link set d0 address {DEVICE_MAC}"))?;
    ip(&format!("addr add {DEVICE}/64 dev d0"))?;
    ip("link set d0 up")?;
    ip(&format!("neigh replace {NODE} lladdr {NODE_MAC} dev d0"))?;
    // To the instances, like the route the node advertises.
    ip(&format!("-6 route add default via {NODE}"))?;
    serve(DEVICE).await?;
    println!("up");
    commands(DEVICE, INSTANCE).await
}

/// Servers that say who they see, then echo.
async fn serve(at: Ipv6Addr) -> Result<()> {
    for port in [WEB, REFUSED] {
        let listener = TcpListener::bind((at, port)).await?;
        tokio::spawn(async move {
            while let Ok((mut tcp, from)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = tcp.write_all(format!("{}\n", from.ip()).as_bytes()).await;
                    let (mut r, mut w) = tcp.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
    }
    let udp = UdpSocket::bind((at, UDP)).await?;
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, from)) = udp.recv_from(&mut buf).await {
            let _ = udp.send_to(&buf[..n], from).await;
        }
    });
    Ok(())
}

/// Do what stdin says, from `me` to the servers at `peer`.
async fn commands(me: Ipv6Addr, peer: Ipv6Addr) -> Result<()> {
    let mut open: Option<tokio::io::BufReader<TcpStream>> = None;
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        let (what, arg) = line.split_once(' ').unwrap_or((&line, ""));
        let done = tokio::time::timeout(PATIENCE, async {
            match what {
                // Connect, and stay connected: who the server saw.
                "open" => {
                    let tcp = TcpStream::connect((peer, arg.parse::<u16>()?)).await?;
                    let mut tcp = tokio::io::BufReader::new(tcp);
                    let mut seen = String::new();
                    tcp.read_line(&mut seen).await?;
                    open = Some(tcp);
                    anyhow::Ok(seen.trim().to_owned())
                }
                // Send this many bytes over it and get them back.
                "echo" => {
                    let tcp = open.as_mut().context("not open")?;
                    let sent = vec![7u8; arg.parse()?];
                    let mut got = vec![0u8; sent.len()];
                    let (mut r, mut w) = tokio::io::split(tcp);
                    let (a, b) = tokio::join!(w.write_all(&sent), r.read_exact(&mut got));
                    a?;
                    b?;
                    Ok(if got == sent { "ok" } else { "garbled" }.into())
                }
                _ => {
                    let udp = UdpSocket::bind((me, 0)).await?;
                    let to = SocketAddr::from((peer, UDP));
                    udp.send_to(b"hi", to).await?;
                    let mut buf = [0; 16];
                    let (n, from) = udp.recv_from(&mut buf).await?;
                    Ok(if from == to && &buf[..n] == b"hi" {
                        "ok"
                    } else {
                        "garbled"
                    }
                    .into())
                }
            }
        })
        .await;
        println!(
            "{}",
            match done {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => match e.downcast_ref::<std::io::Error>().map(std::io::Error::kind) {
                    Some(ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset) =>
                        "refused".into(),
                    _ => format!("error: {e:#}"),
                },
                Err(_) => "timeout".into(),
            }
        );
    }
    Ok(())
}

// --------------------------------------------------------------- ownlab --

fn wire_up() -> Result<(Peer, Peer)> {
    let (mut device, mut instance) = (Peer::start("device")?, Peer::start("instance")?);
    ip("link add tailscale0 type veth peer name d0")?;
    ip("link add titest type veth peer name i0")?;
    ip(&format!("link set d0 netns {}", device.child.id()))?;
    ip(&format!("link set i0 netns {}", instance.child.id()))?;
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1")?;
    ip(&format!("link set tailscale0 address {NODE_MAC}"))?;
    for (dev, addr) in [("tailscale0", NODE), ("titest", GATEWAY)] {
        std::fs::write(format!("/proc/sys/net/ipv6/conf/{dev}/accept_dad"), "0")?;
        ip(&format!("addr add {addr}/64 dev {dev}"))?;
        ip(&format!("link set {dev} up"))?;
    }
    // tailscaled's interface has no neighbors to discover; a veth does.
    ip(&format!(
        "neigh replace {DEVICE} lladdr {DEVICE_MAC} dev tailscale0"
    ))?;
    for peer in [&mut instance, &mut device] {
        ensure!(peer.ask("go")? == "up", "a stand-in didn't come up");
    }
    Ok((device, instance))
}

async fn ownlab() -> Result<()> {
    let (device, instance) = wire_up()?;
    let firewall = Firewall::new()?;
    let endpoints = vec![Endpoint {
        tap: "titest".into(),
        ip: "10.80.0.2".parse()?,
        ip6: Some(INSTANCE),
        project: "default".into(),
    }];
    let policy = Policy {
        endpoints: endpoints.clone(),
        tailnet: vec![INSTANCE],
        ..Policy::default()
    };
    firewall.apply(&policy).await?;

    // Who opens connections, to whom, and who the server then sees.
    let mut sides = [
        (Direction::In, device, INSTANCE, DEVICE),
        (Direction::Out, instance, DEVICE, NODE),
    ];
    for (direction, client, ..) in &mut sides {
        let got = client.ask(&open(WEB))?;
        ensure!(got == "timeout", "{direction:?}: allowed by nobody: {got}");
    }
    ok("with nobody deciding, nobody connects");

    let asked: Asked = Arc::default();
    let allow = Arc::new(Mutex::new(true));
    tailnet::start(&firewall, RECHECK, {
        let (asked, allow) = (asked.clone(), allow.clone());
        move |flow| {
            asked.lock().unwrap().push(flow);
            let yes = *allow.lock().unwrap() && flow.port != REFUSED;
            async move { yes }
        }
    })?;
    for (direction, client, server, seen) in &mut sides {
        println!("  {direction:?}:");
        *allow.lock().unwrap() = true;
        one_way(
            *direction, client, *server, *seen, &asked, &firewall, &policy,
        )
        .await?;

        *allow.lock().unwrap() = false;
        tokio::time::sleep(RECHECK * 2).await;
        let got = client.ask("echo 10")?;
        ensure!(got == "refused", "still connected: {got}");
        ok("taking access away ends an open connection, at once when it is used");
    }

    // Closed to the tailnet, as while a database is restored.
    *allow.lock().unwrap() = true;
    firewall
        .apply(&Policy {
            endpoints,
            ..Policy::default()
        })
        .await?;
    take(&asked);
    ensure!(sides[0].1.ask(&open(WEB))? == "timeout", "closed instance");
    ensure!(take(&asked).is_empty(), "asked about a closed instance");
    ok("an instance closed to the tailnet isn't even asked about");
    println!("connect test passed");
    Ok(())
}

type Asked = Arc<Mutex<Vec<Flow>>>;

fn take(asked: &Asked) -> Vec<Flow> {
    std::mem::take(&mut *asked.lock().unwrap())
}

fn open(port: u16) -> String {
    format!("open {port}")
}

fn ok(what: &str) {
    println!("  ok    {what}");
}

async fn one_way(
    direction: Direction,
    client: &mut Peer,
    server: Ipv6Addr,
    seen: Ipv6Addr,
    asked: &Asked,
    firewall: &Firewall,
    policy: &Policy,
) -> Result<()> {
    let web = Flow {
        direction,
        src: if direction == Direction::In {
            DEVICE
        } else {
            INSTANCE
        },
        dst: server,
        proto: Proto::Tcp,
        port: WEB,
    };
    let seen = seen.to_string();
    let got = client.ask(&open(WEB))?;
    ensure!(got == seen, "allowed: {got}");
    ensure!(take(asked).contains(&web), "wasn't asked about the flow");
    ok(&format!(
        "an allowed connection works, and the server sees {seen}"
    ));

    let got = client.ask(&open(WEB))?;
    ensure!(got == seen, "again: {got}");
    ensure!(take(asked).is_empty(), "asked again too soon");
    ok("the kernel handles the rest without asking");

    ensure!(client.ask("echo 4000000")? == "ok", "a large transfer");
    ok("4 MB go through intact");

    ensure!(client.ask("udp")? == "ok", "UDP");
    ensure!(take(asked).iter().any(|f| f.proto == Proto::Udp));
    ok("UDP works the same way");

    let got = client.ask(&open(REFUSED))?;
    ensure!(got == "refused", "refused port: {got}");
    ensure!(take(asked).iter().any(|f| f.port == REFUSED));
    ok("a refused connection fails at once");

    ensure!(client.ask(&open(WEB))? == seen);
    tokio::time::sleep(RECHECK * 2).await;
    take(asked);
    ensure!(client.ask("echo 10")? == "ok", "after the recheck");
    ensure!(
        take(asked).contains(&web),
        "an open connection wasn't rechecked"
    );
    firewall.apply(policy).await?;
    ensure!(client.ask("echo 10")? == "ok", "after replacing the rules");
    ok("an open connection survives rechecks and new rules");
    Ok(())
}
