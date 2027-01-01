//! The namespaced half of the daemon.

use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket, UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};

use crate::daemon::{AdminKeys, Daemon, Runtime, Target};
use crate::paths::Config;
use crate::services::Services;
use crate::store::Store;

/// Run until told to stop; returns whether to start again.
pub fn run(cfg: &Config) -> Result<bool> {
    // Must happen while single-threaded.
    ownlab_net::ns::enter(&cfg.resolv_conf(), cfg!(feature = "os"))?;
    crate::syslog::start(cfg.system_log(), true);
    raise_fd_limit();
    {
        let mut out = std::io::stdout();
        writeln!(out, "ns-ready")?;
        out.flush()?;
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(main(cfg.clone()))
}

/// Each relayed flow and each VM hold file descriptors; the default soft
/// limit (often 1024) is too low for a busy host.
fn raise_fd_limit() {
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    if limit.current < limit.maximum {
        let raised = rustix::process::Rlimit {
            current: limit.maximum,
            maximum: limit.maximum,
        };
        if let Err(e) = rustix::process::setrlimit(rustix::process::Resource::Nofile, raised) {
            tracing::warn!("raising the file descriptor limit: {e}");
        }
    }
}

fn load_admin_keys(cfg: &Config) -> Result<AdminKeys> {
    let path = cfg.keys_dir().join("s3-admin.json");
    if let Ok(data) = std::fs::read(&path) {
        return Ok(serde_json::from_slice(&data)?);
    }
    let keys = AdminKeys {
        access_key: format!("AKIA{}", ownlab_imds::random_hex(8)?.to_uppercase()),
        secret_key: ownlab_imds::random_hex(20)?,
    };
    std::fs::create_dir_all(cfg.keys_dir())?;
    // Created with mode 0600 from the start: never briefly world-readable.
    ownlab_imds::write_private(&path, &serde_json::to_string_pretty(&keys)?)?;
    Ok(keys)
}

/// Follow whether the host has an IPv6 route to the internet: while it
/// does, IPv6 is routed out through the relay and instances get AAAA
/// records for internet names; while it doesn't, they get only A records,
/// so they don't try IPv6 first and fail.
async fn watch_ipv6(d: Arc<Daemon>) {
    use std::sync::atomic::Ordering;
    let uplink = ownlab_net::uplink::Uplink::new(d.cfg.uplink_socket());
    loop {
        let has = uplink.has_ipv6().await;
        if has != d.ipv6_egress.load(Ordering::Relaxed) {
            match d.links.set_ipv6_egress(has).await {
                Ok(()) => {
                    d.ipv6_egress.store(has, Ordering::Relaxed);
                    if has {
                        tracing::info!(
                            "the host has IPv6: instances may reach the internet over it"
                        );
                    } else {
                        tracing::info!(
                            "the host has no IPv6 route out: internet egress is IPv4 only"
                        );
                    }
                }
                Err(e) => tracing::warn!("switching IPv6 egress: {e:#}"),
            }
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

/// Give networks made before instances had IPv6 addresses (or outside a
/// changed prefix) a /64 of the host's prefix.
async fn assign_subnets6(d: &Arc<Daemon>) {
    for (project, p) in d.store.all().unwrap_or_default() {
        if p.networks
            .values()
            .all(|n| n.subnet6.is_some_and(|s| d.prefix6.contains(&s)))
        {
            continue;
        }
        if let Err(e) = d.mutate(&project, |_| Ok(())).await {
            tracing::warn!(%project, "assigning an IPv6 subnet: {e:#}");
        }
    }
}

/// The host's IPv6 prefix: the configured one, or a random unique local
/// /48 chosen the first time and kept.
fn load_prefix6(cfg: &Config) -> Result<ipnet::Ipv6Net> {
    if let Some(p) = cfg.settings.ipv6_prefix {
        cfg.check_ipv6_prefix()?;
        return Ok(p.trunc());
    }
    let path = cfg.keys_dir().join("ipv6-prefix");
    if let Ok(s) = std::fs::read_to_string(&path) {
        return s
            .trim()
            .parse()
            .with_context(|| format!("reading {}", path.display()));
    }
    let hex = ownlab_imds::random_hex(5)?;
    let mut random = [0u8; 5];
    for (i, b) in random.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)?;
    }
    let prefix = ownlab_net::ipam::ula_prefix(random);
    std::fs::create_dir_all(cfg.keys_dir())?;
    ownlab_imds::write_private(&path, &format!("{prefix}\n"))?;
    tracing::info!(%prefix, "chose the host's IPv6 prefix");
    Ok(prefix)
}

/// The daemon, with what it keeps on disk.
pub fn open(
    cfg: Config,
    links: ownlab_net::links::Links,
    firewall: ownlab_net::firewall::Firewall,
    initrd: Option<std::path::PathBuf>,
) -> Result<Arc<Daemon>> {
    let signer =
        ownlab_imds::Signer::load_or_create(&cfg.keys_dir().join("identity.key"), &cfg.issuer())?;
    let store = Store::open(&cfg.database())?;
    let (publish, _) = tokio::sync::watch::channel(crate::daemon::PublishMap::new());

    Ok(Arc::new(Daemon {
        images: ownlab_image::ImageStore::new(
            cfg.images_dir(),
            ownlab_image::Tools {
                mkfs_erofs: cfg.tools.mkfs_erofs.clone(),
                qemu_img: cfg.tools.qemu_img.clone(),
            },
        ),
        own_volumes: ownlab_storage::VolumeStore::new(cfg.volumes_dir(), &cfg.tools.mkfs_ext4),
        objects: ownlab_s3::Store::open(&cfg.buckets_dir())?,
        links,
        firewall,
        signer,
        admin: load_admin_keys(&cfg)?,
        prefix6: load_prefix6(&cfg)?,
        ipv6_egress: std::sync::atomic::AtomicBool::new(false),
        rt: std::sync::Mutex::new(Runtime::default()),
        reconcile: tokio::sync::Notify::new(),
        restart: tokio::sync::Notify::new(),
        write_lock: tokio::sync::Mutex::new(()),
        net_lock: tokio::sync::Mutex::new(()),
        publish,
        initrd,
        shutting_down: std::sync::atomic::AtomicBool::new(false),
        events: crate::events::Events::default(),
        tailscale: crate::tailscale::Tailscale::new(&cfg),
        web_auth: crate::web::auth::Auth::new(store.clone()),
        registry: if cfg.settings.registry.enabled {
            Some(Arc::new(ownlab_registry::Registry::open(
                &cfg.registry_dir(),
            )?))
        } else {
            None
        },
        store,
        cfg,
        dbs: crate::databases::Runtime::default(),
        sleep: Arc::default(),
    }))
}

/// A daemon that keeps things in `dir`, for tests of what doesn't start
/// instances.
#[cfg(test)]
pub fn test_daemon(dir: &std::path::Path) -> Arc<Daemon> {
    test_daemon_with(dir, crate::paths::Settings::default())
}

/// The same, with settings.
#[cfg(test)]
pub fn test_daemon_with(dir: &std::path::Path, settings: crate::paths::Settings) -> Arc<Daemon> {
    let cfg = Config {
        data_dir: dir.join("data"),
        runtime_dir: dir.join("run"),
        config_file: dir.join("config.toml"),
        socket: dir.join("sock"),
        settings,
        tools: crate::paths::Tools::find(&crate::paths::ToolSettings::default()),
        unprivileged_port_start: 1024,
    };
    for dir in [cfg.keys_dir(), cfg.volumes_dir(), cfg.buckets_dir()] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let links = ownlab_net::links::Links::new().unwrap();
    let firewall = ownlab_net::firewall::Firewall::new().unwrap();
    open(cfg, links, firewall, None).unwrap()
}

async fn main(cfg: Config) -> Result<bool> {
    for dir in [
        cfg.keys_dir(),
        cfg.images_dir(),
        cfg.volumes_dir(),
        cfg.buckets_dir(),
        cfg.scratch_dir(),
    ] {
        std::fs::create_dir_all(dir)?;
    }
    // Instances don't survive a restart: clear leftovers.
    let _ = std::fs::remove_dir_all(cfg.runtime_dir.join("instances"));
    // Forwarded guest sockets of instances that no longer run.
    let _ = std::fs::remove_dir_all(cfg.runtime_dir.join("sockets"));
    let _ = std::fs::remove_dir_all(cfg.scratch_dir());
    std::fs::create_dir_all(cfg.scratch_dir())?;
    let _ = std::fs::remove_dir_all(cfg.snapshots_dir().join(".staging"));

    let links = ownlab_net::links::Links::new()?;
    links.init().await.context("setting up the namespace")?;
    links.delete_all_taps().await?;
    let firewall = ownlab_net::firewall::Firewall::new().context("connecting to nf_tables")?;
    firewall
        .apply(&ownlab_net::firewall::Policy::default())
        .await
        .context("installing firewall rules")?;
    // Everything that reaches the host network goes through the relay:
    // start it before anything needs it.
    ownlab_net::egress::start(
        ownlab_net::uplink::Uplink::new(cfg.uplink_socket()),
        &links,
        firewall.owners(),
    )
    .await
    .context("starting the egress relay")?;
    if let Err(e) = firewall.limit_connections().await {
        tracing::warn!("one project can use up the host's connection tracking: {e:#}");
    }

    let initrd = build_initrd(&cfg).await;
    let d = open(cfg, links, firewall, initrd)?;
    assign_subnets6(&d).await;
    let services = Services(d.clone());

    // API.
    let _ = std::fs::remove_file(&d.cfg.socket);
    if let Some(parent) = d.cfg.socket.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let api = UnixListener::bind(&d.cfg.socket)
        .with_context(|| format!("binding {}", d.cfg.socket.display()))?;
    std::fs::set_permissions(&d.cfg.socket, std::fs::Permissions::from_mode(0o600))?;
    let router = crate::api::socket(d.clone());

    // Metadata service.
    let imds = TcpListener::bind((ownlab_net::METADATA_IP, 80))
        .await
        .context("binding the metadata service")?;
    let imds_router = ownlab_imds::router(Arc::new(services.clone()), d.signer.clone())?;
    let owners = d.firewall.owners().clone();
    tokio::spawn(async move {
        if let Err(e) = crate::limited::serve(imds, imds_router, &owners).await {
            tracing::error!("metadata service: {e}");
        }
    });

    // S3.
    let s3 = TcpListener::bind((ownlab_net::S3_IP, 80))
        .await
        .context("binding the S3 endpoint")?;
    let s3_router = ownlab_s3::router(Arc::new(services.clone()), d.objects.clone());
    let owners = d.firewall.owners().clone();
    tokio::spawn(async move {
        if let Err(e) = crate::limited::serve(s3, s3_router, &owners).await {
            tracing::error!("S3 endpoint: {e}");
        }
    });

    // OCI registry: on the namespace's loopback, reached through published
    // ports and tailscaled's serve, never by instances.
    if d.registry.is_some() {
        crate::registry::serve(&d).await?;
    }

    // DNS for instances (they use their gateway address).
    let dns = UdpSocket::bind(("0.0.0.0", 53))
        .await
        .context("binding DNS")?;
    let owners = d.firewall.owners().clone();
    let dns_backend: Arc<dyn ownlab_net::dns::Backend> = Arc::new(services.clone());
    tokio::spawn(async move {
        let upstream = SocketAddr::new(IpAddr::V4(ownlab_net::UPSTREAM_DNS_IP), 53);
        if let Err(e) = ownlab_net::dns::serve(dns, dns_backend, upstream, &owners).await {
            tracing::error!("DNS: {e}");
        }
    });

    // Published ports.
    tokio::spawn(ingress(d.clone()));
    tokio::spawn(publisher(d.clone(), PUBLISH_RETRY));

    gc_vm_dirs(&d);
    d.rt().leases = crate::daemon::read_leases(&d.cfg.vms_dir());
    let recovered = crate::recovery::recover(&d).await?;
    crate::network::refresh(&d).await;
    // Requests have waited until here.
    tokio::spawn(serve_api(api, router, recovered));
    tokio::spawn(watch_ipv6(d.clone()));
    crate::tailscale::grants::start(&d);
    tokio::spawn(crate::tailscale::run(d.clone(), recovered));
    tokio::spawn(crate::web::run(d.clone(), recovered));
    // Have the guest kernel ready (and the memory floor sized) before the
    // first container needs it; starting one fetches it too.
    tokio::spawn({
        let d = d.clone();
        async move {
            if let Err(e) = crate::instance::container_kernel(&d).await {
                tracing::warn!("{e:#}");
            }
        }
    });
    tokio::spawn(crate::reconcile::run(d.clone(), recovered));
    tokio::spawn(crate::sched::run(d.clone(), recovered));
    tokio::spawn(crate::databases::run(d.clone(), recovered));
    tokio::spawn(crate::housekeeping::run(d.clone(), recovered));
    tracing::info!(socket = %d.cfg.socket.display(), "ready");

    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let restart = tokio::select! {
        _ = term.recv() => false,
        _ = int.recv() => false,
        () = d.restart.notified() => true,
    };
    tracing::info!("stopping instances");
    d.shutting_down.store(true, Ordering::SeqCst);
    if let Some(ts) = &d.tailscale {
        ts.stop().await;
    }
    crate::reconcile::stop_all(&d).await;
    let _ = std::fs::remove_file(&d.cfg.socket);
    Ok(restart)
}

async fn serve_api(api: UnixListener, router: axum::Router, _: crate::recovery::Recovered) {
    if let Err(e) = axum::serve(api, router).await {
        tracing::error!("API server: {e}");
    }
}

/// Build the container initramfs from this very binary.
async fn build_initrd(cfg: &Config) -> Option<std::path::PathBuf> {
    let out = cfg.initrd();
    // Modules only go with a configured kernel: the default one has
    // everything built in.
    let modules = cfg
        .settings
        .kernel
        .as_ref()
        .and(cfg.settings.kernel_modules.clone());
    let result = tokio::task::spawn_blocking({
        let out = out.clone();
        move || -> Result<()> {
            let exe = std::env::current_exe()?;
            ownlab_image::initrd::build(&out, &exe, modules.as_deref())
        }
    })
    .await;
    match result {
        Ok(Ok(())) => Some(out),
        Ok(Err(e)) => {
            tracing::error!("building the guest initramfs: {e:#}");
            None
        }
        Err(e) => {
            tracing::error!("building the guest initramfs: {e}");
            None
        }
    }
}

/// How often ports that couldn't be bound are tried again.
const PUBLISH_RETRY: Duration = Duration::from_secs(30);

/// Keep the supervisor's listeners in sync with the publish map.
async fn publisher(d: Arc<Daemon>, retry: Duration) {
    let mut rx = d.publish.subscribe();
    loop {
        let Ok(stream) = UnixStream::connect(d.cfg.host_socket()).await else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let (reader, mut stream) = stream.into_split();
        let failures = tokio::spawn(publish_failures(d.clone(), reader));
        loop {
            let keys: Vec<(IpAddr, u16)> = rx.borrow_and_update().keys().copied().collect();
            let line = serde_json::to_string(&keys).unwrap_or_default();
            if stream
                .write_all(format!("{line}\n").as_bytes())
                .await
                .is_err()
            {
                break;
            }
            // Ports that couldn't be bound are tried again now and then (their
            // holder may have gone away). Which they are isn't known before
            // the supervisor has answered.
            loop {
                tokio::select! {
                    r = rx.changed() => {
                        if r.is_err() {
                            failures.abort();
                            return;
                        }
                        break;
                    }
                    () = tokio::time::sleep(retry) => {
                        if !d.rt().publish_errors.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
        failures.abort();
    }
}

/// The supervisor answers every publish map with the ports it couldn't
/// bind: remember them (`ownlab ls` shows them) and report new ones.
async fn publish_failures(d: Arc<Daemon>, reader: tokio::net::unix::OwnedReadHalf) {
    use tokio::io::AsyncBufReadExt as _;
    let mut lines = tokio::io::BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let Ok(failed) = serde_json::from_str::<Vec<(IpAddr, u16, String)>>(&line) else {
            continue;
        };
        let failed: std::collections::HashMap<_, _> = failed
            .into_iter()
            .map(|(ip, port, e)| ((ip, port), e))
            .collect();
        let new: Vec<_> = {
            let mut rt = d.rt();
            let new = failed
                .iter()
                .filter(|(k, e)| rt.publish_errors.get(*k) != Some(*e))
                .map(|(k, e)| (*k, e.clone()))
                .collect();
            rt.publish_errors = failed;
            new
        };
        for ((bind, port), error) in new {
            tracing::warn!("cannot publish {}: {error}", SocketAddr::new(bind, port));
            for (project, workload) in d.workloads_publishing(bind, port) {
                d.events.emit(crate::events::event(
                    &project,
                    "workload",
                    workload.as_str(),
                    None,
                    "port-failed",
                    Some(format!("host port {port} is not published: {error}")),
                ));
            }
        }
    }
}

/// Connections forwarded by the supervisor: `"<bind> <port>\n"` + payload.
async fn ingress(d: Arc<Daemon>) {
    let path = d.cfg.ingress_socket();
    let _ = std::fs::remove_file(&path);
    let listener = match UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("binding {}: {e}", path.display());
            return;
        }
    };
    loop {
        let mut stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                // E.g. out of file descriptors: back off instead of spinning.
                tracing::warn!("ingress: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let d = d.clone();
        tokio::spawn(async move {
            let mut header = Vec::new();
            let mut b = [0u8; 1];
            while header.len() < 128 {
                match stream.read(&mut b).await {
                    Ok(1) if b[0] == b'\n' => break,
                    Ok(1) => header.push(b[0]),
                    _ => return,
                }
            }
            let header = String::from_utf8_lossy(&header);
            let Some((bind, port)) = header.split_once(' ') else {
                return;
            };
            let (Ok(bind), Ok(port)) = (bind.parse::<IpAddr>(), port.parse::<u16>()) else {
                return;
            };
            let target = d.publish.borrow().get(&(bind, port)).cloned();
            // Kept until the connection is closed.
            let mut _in_use = None;
            let addr = match target {
                Some(Target::Registry) => crate::registry::LISTEN,
                Some(Target::WebSetup) => crate::web::SETUP_LISTEN,
                Some(Target::Instances(v)) => {
                    let Some((project, workload, guest, sleeps)) = d.publishing(bind, port) else {
                        return;
                    };
                    if sleeps {
                        let to = crate::sleep::connect(&d, &project, &workload, guest).await;
                        if let Some((mut tcp, _in_use)) = to {
                            ownlab_net::relay::relay(&mut stream, &mut tcp).await;
                        }
                        return;
                    }
                    _in_use = Some(crate::sleep::hold(&d, &project, &workload));
                    let mut rt = d.rt();
                    let next = rt.rr.entry((bind, port)).or_insert(0);
                    match crate::tailscale::relay::turn(&v, next) {
                        Some(addr) => addr,
                        None => return,
                    }
                }
                None => return,
            };
            match tokio::net::TcpStream::connect(addr).await {
                Ok(mut tcp) => {
                    ownlab_net::relay::relay(&mut stream, &mut tcp).await;
                }
                Err(e) => tracing::debug!("published port {port}: connecting to {addr}: {e}"),
            }
        });
    }
}

/// Removes disks of VMs whose workload no longer exists. Deleting a
/// workload removes them once its instances have stopped, but a daemon
/// restart can cut that short, and a new VM with the same name must not
/// inherit an old disk. Runs before any instance starts.
fn gc_vm_dirs(d: &Daemon) {
    let root = d.cfg.vms_dir();
    let Ok(projects) = std::fs::read_dir(&root) else {
        return;
    };
    for project_dir in projects.flatten() {
        let project = project_dir.file_name().to_string_lossy().into_owned();
        let workloads = match project.parse().map(|p| d.store.load_project(&p)) {
            Ok(Ok(p)) => p.workloads.clone(),
            // What it has isn't known, so nothing is known to be left over.
            Ok(Err(e)) => {
                tracing::warn!(%project, "leaving its VMs' disks: {e:#}");
                continue;
            }
            // Not a project's name.
            Err(_) => std::collections::BTreeMap::default(),
        };
        for dir in std::fs::read_dir(project_dir.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = dir.file_name().to_string_lossy().into_owned();
            let exists = name
                .parse()
                .ok()
                .and_then(|n| workloads.get(&n))
                .is_some_and(|w| w.spec.kind == ownlab_api::resource::WorkloadKind::Vm);
            if !exists {
                tracing::info!(%project, workload = %name, "removing disks of deleted VM");
                if let Err(e) = std::fs::remove_dir_all(dir.path()) {
                    tracing::warn!(path = %dir.path().display(), "{e:#}");
                }
            }
        }
        let _ = std::fs::remove_dir(project_dir.path()); // only if now empty
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    use super::*;

    /// A new VM mustn't inherit an old disk, and none may lose its own.
    #[tokio::test]
    async fn only_disks_of_deleted_vms_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let d = test_daemon(dir.path());
        let mut p = crate::store::Project::default();
        for (name, kind) in [("vm", "vm"), ("web", "container")] {
            let spec = serde_json::json!({ "name": name, "kind": kind, "image": "x" });
            let spec = serde_json::from_value(spec).unwrap();
            let rec = crate::store::WorkloadRecord::new(spec, ownlab_api::api::Origin::Cli);
            p.workloads.insert(name.parse().unwrap(), rec);
        }
        let none = crate::store::Project::default();
        d.store
            .save_project(&"shop".parse().unwrap(), &none, &p)
            .unwrap();
        let disk = |p, w| d.cfg.vm_disk(p, w, 0);
        let all = [
            disk("shop", "vm"),
            disk("shop", "web"),
            disk("shop", "gone"),
            disk("gone", "vm"),
        ];
        for disk in &all {
            std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
            std::fs::write(disk, "").unwrap();
        }
        gc_vm_dirs(&d);
        assert_eq!(all.map(|d| d.exists()), [true, false, false, false]);
    }

    #[tokio::test]
    async fn a_port_that_was_taken_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let d = test_daemon(dir.path());
        std::fs::create_dir_all(&d.cfg.runtime_dir).unwrap();
        let supervisor = UnixListener::bind(d.cfg.host_socket()).unwrap();
        let key = (IpAddr::from([127, 0, 0, 1]), 8080);
        d.publish.send_replace([(key, Target::Registry)].into());
        let task = tokio::spawn(publisher(d.clone(), Duration::from_millis(50)));

        let (stream, _) = supervisor.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        let mut next = async || {
            let line = tokio::time::timeout(Duration::from_secs(10), lines.next_line());
            line.await.expect("asked again").unwrap().unwrap()
        };
        let asked = next().await;
        // It answers once the daemon waits for the next change.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let failed = serde_json::json!([[key.0, key.1, "in use"]]);
        writer
            .write_all(format!("{failed}\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(next().await, asked);
        task.abort();
    }
}
