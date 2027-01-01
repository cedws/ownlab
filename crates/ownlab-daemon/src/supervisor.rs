//! The host-side half of the daemon.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::process::Command;
use tokio::signal::unix::{SignalKind, signal};

use crate::paths::Config;

pub fn run(cfg: &Config) -> Result<()> {
    cfg.check_required_tools()?;
    Config::check_landlock()?;
    if let Err(e) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
    {
        bail!("cannot open /dev/kvm ({e}); add your user to the `kvm` group");
    }
    cfg.ensure_private_dirs()?;
    if std::os::unix::net::UnixStream::connect(&cfg.socket).is_ok() {
        bail!("a daemon is already listening on {}", cfg.socket.display());
    }
    // Held until the process exits: two daemons sharing a runtime
    // directory would replace each other's initramfs and sockets.
    let _lock = cfg.lock_runtime_dir()?;
    crate::syslog::start(cfg.system_log(), false);
    cfg.check_guest_artifacts()?;
    std::fs::write(
        cfg.resolv_conf(),
        format!("nameserver {}\n", ownlab_net::UPSTREAM_DNS_IP),
    )?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let metrics = crate::telemetry::Metrics::from_config(cfg)?;
    let result = runtime.block_on(async {
        if let Some(m) = &metrics {
            m.spawn_sampler(cfg.socket.clone());
        }
        supervise(cfg).await
    });
    if let Some(m) = metrics {
        m.shutdown();
    }
    if result? {
        drop(runtime);
        return Err(start_again());
    }
    Ok(())
}

/// Replace this process with a new daemon, which keeps its PID, so whatever
/// runs it (systemd, a terminal) doesn't notice. Only returns if that fails.
fn start_again() -> anyhow::Error {
    use std::os::unix::process::CommandExt as _;
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => return e.into(),
    };
    // If the binary was replaced meanwhile, run the new one.
    let exe = exe
        .to_str()
        .and_then(|s| s.strip_suffix(" (deleted)"))
        .map_or(exe.clone(), Into::into);
    tracing::info!("restarting");
    let e = std::process::Command::new(&exe)
        .args(std::env::args_os().skip(1))
        .exec();
    anyhow::anyhow!("restarting {}: {e}", exe.display())
}

/// Returns whether the daemon is to be started again.
async fn supervise(cfg: &Config) -> Result<bool> {
    tracing::info!(
        data_dir = %cfg.data_dir.display(),
        socket = %cfg.socket.display(),
        "starting ownlab daemon",
    );
    let _ = std::fs::remove_file(cfg.host_socket());
    let control =
        UnixListener::bind(cfg.host_socket()).context("binding the host control socket")?;
    // Host sockets for the egress relay; bound before the inner daemon
    // starts, so its first flows don't race the listener.
    let _ = std::fs::remove_file(cfg.uplink_socket());
    let uplink = UnixListener::bind(cfg.uplink_socket()).context("binding the uplink socket")?;
    tokio::spawn(ownlab_net::uplink::serve(uplink, "/etc/resolv.conf".into()));

    // Instances don't survive a daemon: if the last one died without
    // stopping its VMs, they still run (and hold their volumes).
    let leftover = ownlab_vmm::kill_leftover_vmms(&cfg.runtime_dir.join("instances"));
    if leftover > 0 {
        tracing::warn!(
            "killed {leftover} VM process(es) left running by a daemon that did not shut down cleanly"
        );
    }

    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.args(std::env::args_os().skip(1))
        .env(crate::INNER_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    // If the supervisor dies, the inner daemon stops its VMs and exits.
    ownlab_vmm::die_with_parent(&mut cmd, rustix::process::Signal::TERM);
    let mut child = cmd.spawn().context("starting the inner daemon")?;
    let pid = child.id().context("inner daemon exited immediately")?;

    // Wait until the child has entered its namespaces.
    let mut lines = BufReader::new(child.stdout.take().expect("piped")).lines();
    match lines.next_line().await? {
        Some(l) if l == "ns-ready" => {}
        _ => {
            let status = child.wait().await?;
            bail!("inner daemon failed to start ({status})");
        }
    }
    let ingress = cfg.ingress_socket();
    tokio::spawn(async move {
        loop {
            match control.accept().await {
                Ok((stream, _)) => {
                    tokio::spawn(serve_control(stream, ingress.clone()));
                }
                Err(e) => {
                    tracing::error!("control socket: {e}");
                    return;
                }
            }
        }
    });

    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let result = tokio::select! {
        status = child.wait() => {
            let status = status?;
            match status.code() {
                Some(0) => Ok(false),
                Some(crate::RESTART_EXIT) => Ok(true),
                _ => Err(anyhow::anyhow!("inner daemon exited: {status}")),
            }
        }
        _ = term.recv() => shutdown(&mut child).await.map(|()| false),
        _ = int.recv() => shutdown(&mut child).await.map(|()| false),
    };
    // The inner daemon leads a process group that holds every VMM it
    // started. If it crashed, or left anything behind on shutdown, those
    // processes would keep running with their disks open; end them all.
    kill_process_group(pid);
    let _ = std::fs::remove_file(cfg.host_socket());
    let _ = std::fs::remove_file(cfg.uplink_socket());
    result
}

fn kill_process_group(leader: u32) {
    let pgid = i32::try_from(leader)
        .ok()
        .and_then(rustix::process::Pid::from_raw);
    if let Some(pgid) = pgid {
        match rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL) {
            Ok(()) => tracing::debug!("killed leftover processes of the inner daemon"),
            // Nothing left: the normal case after a clean shutdown.
            Err(rustix::io::Errno::SRCH) => {}
            Err(e) => tracing::warn!("killing leftover processes: {e}"),
        }
    }
}

async fn shutdown(child: &mut tokio::process::Child) -> Result<()> {
    tracing::info!("shutting down");
    if let Some(pid) = child.id() {
        let pid = rustix::process::Pid::from_raw(i32::try_from(pid)?).context("bad pid")?;
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
    }
    if tokio::time::timeout(std::time::Duration::from_secs(90), child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await;
    }
    Ok(())
}

/// The inner daemon sends the full set of published ports, one JSON
/// line per change. Keep listeners in sync with it, and answer each line
/// with the ports that couldn't be bound (`[[addr, port, error], ...]`).
async fn serve_control(stream: UnixStream, ingress: std::path::PathBuf) {
    let mut listeners = Listeners::new(ingress);
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let Ok(wanted) = serde_json::from_str::<Vec<Socket>>(&line) else {
            continue;
        };
        let failed = listeners.sync(&wanted).await;
        let reply = serde_json::to_string(&failed).unwrap_or_default();
        if writer
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .is_err()
        {
            break;
        }
    }
    listeners.sync(&[]).await;
}

/// An address and port of the host.
type Socket = (IpAddr, u16);

/// The published ports that are listened on.
struct Listeners {
    ingress: std::path::PathBuf,
    bound: HashMap<Socket, tokio::task::JoinHandle<()>>,
}

impl Listeners {
    fn new(ingress: std::path::PathBuf) -> Self {
        Self {
            ingress,
            bound: HashMap::new(),
        }
    }

    /// Listen on what is `wanted`, and on nothing else. Returns what couldn't
    /// be bound, and why.
    async fn sync(&mut self, wanted: &[Socket]) -> Vec<(IpAddr, u16, String)> {
        let unwanted = self.bound.extract_if(|k, _| !wanted.contains(k));
        for (key, task) in unwanted.collect::<Vec<_>>() {
            task.abort();
            // The listener is closed once the task has ended, and the same
            // port can't be bound at another address before.
            let _ = task.await;
            tracing::info!("unpublished {}", SocketAddr::from(key));
        }
        let mut failed = Vec::new();
        for &key in wanted {
            if self.bound.contains_key(&key) {
                continue;
            }
            let addr = SocketAddr::from(key);
            match TcpListener::bind(addr).await {
                Ok(l) => {
                    tracing::info!("published {addr}");
                    let task = tokio::spawn(accept_loop(l, key, self.ingress.clone()));
                    self.bound.insert(key, task);
                }
                Err(e) => {
                    tracing::error!("cannot publish {addr}: {e}");
                    failed.push((key.0, key.1, e.to_string()));
                }
            }
        }
        failed
    }
}

async fn accept_loop(listener: TcpListener, key: Socket, ingress: std::path::PathBuf) {
    loop {
        let mut tcp = match listener.accept().await {
            Ok((tcp, _)) => tcp,
            Err(e) => {
                // E.g. out of file descriptors: back off instead of spinning.
                tracing::warn!("published port {}: accept: {e}", key.1);
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let ingress = ingress.clone();
        // A client that vanished doesn't keep a workload from sleeping.
        if let Err(e) = ownlab_net::egress::keepalive(&tcp) {
            tracing::debug!("published port {}: keepalive: {e}", key.1);
        }
        tokio::spawn(async move {
            let Ok(mut inner) = UnixStream::connect(&ingress).await else {
                return;
            };
            if inner
                .write_all(format!("{} {}\n", key.0, key.1).as_bytes())
                .await
                .is_err()
            {
                return;
            }
            ownlab_net::relay::relay(&mut tcp, &mut inner).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use super::*;

    /// The model is `proofs/Ownlab/Listeners.lean`.
    #[tokio::test]
    async fn ports_are_bound_as_the_model_says() {
        // Two that nothing listens on at any address.
        let free = [(); 2].map(|()| std::net::TcpListener::bind("0.0.0.0:0").unwrap());
        let ports = free.map(|l| l.local_addr().unwrap().port());
        let addresses = [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(127, 0, 0, 2),
        ];
        let sockets = |s: &str| -> Vec<Socket> {
            let all = s.split(',').filter(|s| *s != "none");
            all.map(|s| {
                let (address, port) = s.split_once(':').unwrap();
                let address = addresses[address.parse::<usize>().unwrap()];
                (address.into(), ports[port.parse::<usize>().unwrap()])
            })
            .collect()
        };
        let sorted = |mut l: Vec<Socket>| {
            l.sort_unstable();
            l
        };

        let vectors = include_str!("../testdata/listeners.txt");
        for case in vectors.split("case ").skip(1) {
            let mut listeners = Listeners::new("/nowhere".into());
            let mut others = BTreeMap::<Socket, std::net::TcpListener>::new();
            for line in case.lines().skip(1) {
                let l: Vec<&str> = line.split(' ').collect();
                let [taken, wanted, "=", bound, failed] = l[..] else {
                    panic!("{line}");
                };
                let taken = sockets(taken);
                others.retain(|s, _| taken.contains(s));
                for s in taken {
                    others
                        .entry(s)
                        .or_insert_with(|| std::net::TcpListener::bind(s).unwrap());
                }
                let missing = listeners.sync(&sockets(wanted)).await;
                let missing = missing.into_iter().map(|(ip, port, _)| (ip, port));
                assert_eq!(missing.collect::<Vec<_>>(), sockets(failed), "{line}");
                let now = listeners.bound.keys().copied().collect();
                assert_eq!(sorted(now), sorted(sockets(bound)), "{line}");
            }
            listeners.sync(&[]).await;
        }
    }
}
