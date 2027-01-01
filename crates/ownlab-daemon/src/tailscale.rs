//! Tailscale integration: the daemon runs its own `tailscaled` inside its
//! network namespace and makes it a subnet router for the host's IPv6
//! prefix.
//!
//! - tailscaled's TUN device (`tailscale0`) lives in ownlab's namespace, so
//!   it needs no privileges and never touches the host's network or the
//!   host's own Tailscale node.
//! - The node advertises the host's IPv6 prefix (one route, whatever the
//!   projects: each gets a /64 of it). Approving the route in the admin
//!   console makes instances routable from the tailnet, but the firewall
//!   only lets through what the tailnet policy grants, by the names of
//!   workloads (see [`grants`]). Workloads reach devices on the tailnet the
//!   same way, as this node.
//! - Subnet-route SNAT is off: workloads see the real tailnet address of
//!   the client.
//! - ownlab's DNS server answers tailnet clients for `*.ownlab.internal`
//!   (point a split-DNS nameserver at the node's Tailscale address).
//! - tailscaled's own netfilter management and DNS configuration are off;
//!   ownlab's nftables table is the only policy.
//! - With the built-in registry on the tailnet, tailscaled's serve terminates
//!   HTTPS for the node's name (with its tailnet certificate) and proxies to
//!   the registry on ownlab's loopback. tailscaled handles those connections
//!   itself, so the firewall's tailnet input rules stay as they are.
//! - A workload with a `service` is served as that Tailscale Service: the
//!   node advertises it, and tailscaled's serve answers on the Service's
//!   address and proxies to the workload's instances through a relay on
//!   ownlab's loopback (see [`relay`]). The tailnet policy grants access to
//!   the Service by name, and the subnet route isn't involved, so the
//!   firewall's tailnet rules don't apply either. The node must be tagged,
//!   and the Service defined in the tailnet.
//! - ownlab configures tailscaled through its `LocalAPI` (see [`localapi`]);
//!   it doesn't run the `tailscale` CLI.

pub mod grants;
mod localapi;
pub(crate) mod relay;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ipnet::IpNet;
use ownlab_api::name::Name;
use ownlab_api::resource::ServiceSpec;
use ownlab_api::status::{InstanceState, TailnetServiceStatus, TailscaleStatus};
use serde_json::{Value, json};
use tokio::process::{Child, Command};
use tokio::sync::Notify;

use crate::daemon::Daemon;
use crate::paths::{Config, TailscaleSettings};

const POLL: Duration = Duration::from_secs(3);
/// How often to retry a serve configuration tailscaled refused.
const SERVE_RETRY: Duration = Duration::from_secs(60);

/// The registry's serve setup.
#[derive(Debug, Default)]
struct ServeStatus {
    /// The registry's host name on the tailnet, once served.
    host: Option<String>,
    /// The S3 endpoint's URL on the tailnet, once served.
    s3: Option<String>,
    error: Option<String>,
}

#[derive(Debug)]
pub struct Tailscale {
    settings: TailscaleSettings,
    tailscaled: PathBuf,
    api: localapi::LocalApi,
    socket: PathBuf,
    state_dir: PathBuf,
    log: PathBuf,
    status: Mutex<TailscaleStatus>,
    tailnet: Mutex<grants::Tailnet>,
    /// The tailnet HTTPS port to serve the registry on, if any.
    registry_port: Option<u16>,
    /// The tailnet HTTPS port to serve the web console on, if any.
    web_port: Option<u16>,
    /// The tailnet HTTPS port to serve S3 on, if any.
    s3_port: Option<u16>,
    serve: Mutex<ServeStatus>,
    relays: relay::Relays,
    shutdown: Notify,
    stopped: Notify,
}

impl Tailscale {
    /// `None` unless enabled in `config.toml`.
    pub fn new(cfg: &Config) -> Option<Self> {
        let settings = cfg.settings.tailscale.clone();
        if !settings.enabled {
            return None;
        }
        let (registry_port, web_port) = (cfg.registry_tailnet_port(), cfg.web_tailnet_port());
        let s3_port = free_s3_port(registry_port, web_port, cfg.s3_tailnet_port());
        if let (None, Some(port)) = (s3_port, cfg.s3_tailnet_port()) {
            tracing::warn!(
                port,
                "tailscale: S3 isn't served: its port is the console's or the registry's; \
                 set another `s3_port`"
            );
        }
        Some(Self {
            tailscaled: cfg.tools.tailscaled.clone(),
            api: localapi::LocalApi::new(&cfg.runtime_dir.join("tailscaled.sock")),
            socket: cfg.runtime_dir.join("tailscaled.sock"),
            state_dir: cfg.data_dir.join("tailscale"),
            log: cfg.data_dir.join("logs").join("tailscaled.log"),
            status: Mutex::new(TailscaleStatus {
                enabled: true,
                ..TailscaleStatus::default()
            }),
            tailnet: Mutex::default(),
            settings,
            registry_port,
            web_port,
            s3_port,
            serve: Mutex::default(),
            relays: relay::Relays::default(),
            shutdown: Notify::new(),
            stopped: Notify::new(),
        })
    }

    pub fn status(&self) -> TailscaleStatus {
        self.lock().clone()
    }

    /// The tailnet as of the last poll.
    pub fn tailnet(&self) -> std::sync::MutexGuard<'_, grants::Tailnet> {
        self.tailnet
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TailscaleStatus> {
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn serve_lock(&self) -> std::sync::MutexGuard<'_, ServeStatus> {
        self.serve
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The registry's host on the tailnet (`node.tailnet.ts.net`, with a
    /// port unless it is 443), once it is served.
    pub fn registry_host(&self) -> Option<String> {
        self.serve_lock().host.clone()
    }

    /// The S3 endpoint's URL on the tailnet, once it is served.
    pub fn s3_endpoint(&self) -> Option<String> {
        self.serve_lock().s3.clone()
    }

    /// Why the registry isn't on the tailnet, if it should be.
    pub fn registry_error(&self) -> Option<String> {
        let serve = self.serve_lock();
        match (&serve.error, self.registry_port, &serve.host) {
            (Some(e), _, _) => Some(e.clone()),
            (None, Some(_), None) => Some("waiting for the tailnet connection".into()),
            _ => None,
        }
    }

    fn hostname(&self) -> String {
        self.settings
            .hostname
            .clone()
            .unwrap_or_else(|| "ownlab".into())
    }

    /// Stop tailscaled (on daemon shutdown) and wait for it to exit.
    pub async fn stop(&self) {
        self.shutdown.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(7), self.stopped.notified()).await;
    }

    fn spawn_tailscaled(&self) -> Result<Child> {
        std::fs::create_dir_all(&self.state_dir)?;
        if let Some(dir) = self.log.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let log = std::fs::File::create(&self.log)?;
        let _ = std::fs::remove_file(&self.socket);
        Command::new(&self.tailscaled)
            .arg0("tailscaled")
            .arg(format!("--tun={}", ownlab_net::TAILNET_IF))
            .arg(format!("--statedir={}", self.state_dir.display()))
            .arg(format!("--socket={}", self.socket.display()))
            .arg("--port=0")
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("starting {}", self.tailscaled.display()))
    }

    /// Bring the node up with ownlab's settings (like `tailscale up
    /// --reset`). Without an auth key this starts an interactive login, whose
    /// URL shows up in `status`.
    async fn up(&self, routes: &[IpNet]) -> Result<()> {
        let auth_key = match &self.settings.auth_key_file {
            Some(file) => Some(
                std::fs::read_to_string(file)
                    .with_context(|| format!("reading {}", file.display()))?
                    .trim()
                    .to_owned(),
            ),
            None => None,
        };
        let prefs = localapi::NodePrefs {
            control_url: self
                .settings
                .login_server
                .clone()
                .unwrap_or_else(|| localapi::DEFAULT_CONTROL_URL.into()),
            hostname: self.hostname(),
            routes: strings(routes),
            tags: self.settings.tags.clone(),
        };
        self.api.up(&prefs, auth_key.as_deref()).await
    }

    async fn set_routes(&self, routes: &[IpNet]) -> Result<()> {
        self.api.set_routes(&strings(routes)).await
    }

    async fn poll(&self, routes: &[IpNet]) -> Result<NodeInfo> {
        let v = self.api.status().await?;
        let me = &v["Self"];
        let strings = |v: &serde_json::Value| -> Vec<String> {
            v.as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect()
        };
        let addresses = strings(&me["TailscaleIPs"]);
        let mut approved = strings(&me["PrimaryRoutes"]);
        if approved.is_empty() {
            approved = strings(&me["AllowedIPs"])
                .into_iter()
                .filter(|r| !r.ends_with("/32") && !r.ends_with("/128"))
                .collect();
        }
        let nonempty = |s: &serde_json::Value| {
            s.as_str()
                .filter(|s| !s.is_empty())
                .map(|s| s.trim_end_matches('.').to_owned())
        };
        let node = NodeInfo::from_status(&v);
        self.tailnet().update(&v);
        let mut st = self.lock();
        *st = TailscaleStatus {
            enabled: true,
            state: nonempty(&v["BackendState"]),
            auth_url: nonempty(&v["AuthURL"]),
            hostname: nonempty(&me["HostName"]),
            dns_name: node.dns_name.clone(),
            addresses,
            advertised_routes: routes.iter().map(ToString::to_string).collect(),
            approved_routes: approved,
            services: std::mem::take(&mut st.services),
            error: None,
        };
        Ok(node)
    }

    /// Bring tailscaled's serve configuration and advertised Services in
    /// line with the registry's settings and the workloads.
    async fn sync_serve(&self, d: &Arc<Daemon>, node: &NodeInfo, applied: &mut Applied) {
        let wanted = wanted_services(d);
        let ports = wanted.iter().flat_map(|w| {
            let endpoints = w.spec.endpoints.iter();
            endpoints.map(|e| (w.project.clone(), w.workload.clone(), e.target))
        });
        let targets: relay::Targets = {
            let d = Arc::downgrade(d);
            Arc::new(move |(project, workload, port)| {
                let ips = d.upgrade().map(|d| running_at(&d, project, workload));
                let ips = ips.into_iter().flatten();
                ips.map(|ip| SocketAddr::new(ip, *port)).collect()
            })
        };
        let relays = self.relays.sync(&ports.collect(), &targets).await;

        let mounts = node_mounts(self.registry_port, self.web_port, self.s3_port);
        let mut config = json!({});
        let mut node_error = None;
        if !mounts.is_empty() {
            match &node.dns_name {
                None => {
                    node_error =
                        Some("the node has no DNS name; enable MagicDNS for the tailnet".into());
                }
                // Without certificates tailscaled would accept the
                // configuration but fail every TLS handshake.
                Some(dns) if !node.cert_domains.contains(dns) => {
                    node_error = Some(NO_CERTS.into());
                }
                Some(dns) => config = localapi::https_proxies(dns, &mounts),
            }
        }
        let registry_error = node_error.clone().filter(|_| self.registry_port.is_some());

        // Workloads, as Services.
        let mut services = serde_json::Map::new();
        let mut statuses = Vec::new();
        for w in &wanted {
            let name = format!("svc:{}", w.spec.name);
            let dns_name = node.suffix.as_ref().map(|s| format!("{}.{s}", w.spec.name));
            let http = w.spec.endpoints.iter().any(|e| e.mode.is_http());
            let https = w
                .spec
                .endpoints
                .iter()
                .any(|e| e.mode == ownlab_api::net::ServeMode::Https);
            let error = if node.tags.is_empty() {
                Some(
                    "only tagged nodes can host Tailscale Services: set `tags` under \
                     [tailscale] in the daemon's config.toml"
                        .to_owned(),
                )
            } else if http && dns_name.is_none() {
                Some("HTTP endpoints need MagicDNS: enable it for the tailnet".to_owned())
            } else if https && node.cert_domains.is_empty() {
                Some(NO_CERTS.to_owned())
            } else {
                None
            };
            if error.is_none() {
                let endpoints: Vec<localapi::ServiceEndpoint> = w
                    .spec
                    .endpoints
                    .iter()
                    .filter_map(|e| {
                        let key = (w.project.clone(), w.workload.clone(), e.target);
                        Some(localapi::ServiceEndpoint {
                            mode: e.mode,
                            port: e.port,
                            target: *relays.get(&key)?,
                        })
                    })
                    .collect();
                services.insert(
                    name.clone(),
                    localapi::service_config(
                        dns_name.as_deref().unwrap_or_default(),
                        &endpoints,
                        &w.spec.app_caps,
                    ),
                );
            }
            statuses.push(TailnetServiceStatus {
                addresses: node.service_ips.get(&name).cloned().unwrap_or_default(),
                name,
                project: w.project.to_string(),
                workload: w.workload.to_string(),
                dns_name,
                endpoints: w.spec.endpoints.iter().map(ToString::to_string).collect(),
                instances: running_at(d, &w.project, &w.workload).len(),
                error,
            });
        }
        let advertise: Vec<String> = services.keys().cloned().collect();
        if !services.is_empty() {
            config["Services"] = Value::Object(services);
        }

        let want = (config, advertise);
        if applied.done.as_ref() != Some(&want)
            && applied
                .failed
                .as_ref()
                .is_none_or(|(f, at)| *f != want || at.elapsed() >= SERVE_RETRY)
        {
            match self.apply_serve(&want.0, &want.1).await {
                Ok(()) => {
                    let before = applied.done.as_ref().map(|(_, s)| s.clone());
                    if before.as_ref() != Some(&want.1) && !want.1.is_empty() {
                        tracing::info!(services = %want.1.join(", "), "tailscale: advertised services");
                    }
                    applied.done = Some(want);
                    applied.failed = None;
                    applied.error = None;
                }
                Err(e) => {
                    let e = format!("configuring tailscaled's serve: {e:#}");
                    if applied.error.as_ref() != Some(&e) {
                        tracing::warn!("tailscale: {e}");
                    }
                    applied.done = None;
                    applied.failed = Some((want, Instant::now()));
                    applied.error = Some(e);
                }
            }
        }

        let node_served = node_error.is_none()
            && applied
                .done
                .as_ref()
                .is_some_and(|(c, _)| c.get("Web").is_some());
        {
            let mut serve = self.serve_lock();
            let host = match (node_served, self.registry_port, &node.dns_name) {
                (true, Some(443), Some(dns)) => Some(dns.clone()),
                (true, Some(port), Some(dns)) => Some(format!("{dns}:{port}")),
                _ => None,
            };
            if host.is_some() && serve.host != host {
                tracing::info!(host = %host.as_deref().unwrap_or_default(), "tailscale: serving the registry");
            }
            serve.host = host;
            // The node's mounts (registry, console, S3) are served together.
            serve.s3 = match (node_served, self.s3_port, &node.dns_name) {
                (true, Some(port), Some(dns)) => Some(format!("https://{dns}:{port}")),
                _ => None,
            };
            serve.error =
                registry_error.or_else(|| self.registry_port.and_then(|_| applied.error.clone()));
        }
        for st in &mut statuses {
            if st.error.is_none() {
                st.error.clone_from(&applied.error);
            }
        }
        self.lock().services = statuses;
    }

    /// Replace tailscaled's serve configuration, then advertise `services`.
    async fn apply_serve(&self, config: &Value, services: &[String]) -> Result<()> {
        if let Err(e) = self.api.set_serve_config(config).await {
            // tailscaled refuses to change how a Service's port is served
            // (say, from TCP to HTTPS) in one step: drop the Services, then
            // serve them as they should be.
            let mut bare = config.clone();
            if bare
                .as_object_mut()
                .and_then(|c| c.remove("Services"))
                .is_none()
            {
                return Err(e);
            }
            self.api.set_serve_config(&bare).await?;
            self.api.set_serve_config(config).await?;
        }
        self.api.set_services(services).await
    }

    fn set_error(&self, e: &anyhow::Error) {
        let mut st = self.lock();
        st.error = Some(format!("{e:#}"));
    }
}

/// S3's port on the tailnet, unless something else is served there.
fn free_s3_port(registry: Option<u16>, web: Option<u16>, s3: Option<u16>) -> Option<u16> {
    s3.filter(|port| ![registry, web].contains(&Some(*port)))
}

/// What is served on the node's own name: ports, mount points, and where they
/// lead. On one port with the console, the registry keeps `/v2/`.
fn node_mounts(
    registry: Option<u16>,
    web: Option<u16>,
    s3: Option<u16>,
) -> Vec<(u16, &'static str, String)> {
    let mut mounts = Vec::new();
    if let Some(port) = registry {
        // tailscaled strips the mount point before proxying, and joins
        // what's left to the target's path.
        let (mount, path) = if web == Some(port) {
            ("/v2/", "/v2")
        } else {
            ("/", "")
        };
        mounts.push((
            port,
            mount,
            format!("http://{}{path}", crate::registry::LISTEN),
        ));
    }
    if let Some(port) = web {
        mounts.push((port, "/", format!("http://{}", crate::web::LISTEN)));
    }
    // S3, for operators' clients: path-style requests on a port of its own
    // (bucket names would clash with the console's paths).
    if let Some(port) = s3 {
        mounts.push((port, "/", format!("http://{}", ownlab_net::S3_IP)));
    }
    mounts
}

const NO_CERTS: &str =
    "the tailnet needs HTTPS certificates enabled (under DNS in the admin console)";

/// What ownlab needs from tailscaled's status besides [`TailscaleStatus`].
#[derive(Debug, Default)]
struct NodeInfo {
    /// The node's DNS name on the tailnet.
    dns_name: Option<String>,
    /// The tailnet's DNS suffix (`tail1234.ts.net`), if `MagicDNS` is on.
    suffix: Option<String>,
    /// Names tailscaled can get HTTPS certificates for.
    cert_domains: Vec<String>,
    /// The node's ACL tags.
    tags: Vec<String>,
    /// Services the node is approved to host, with their addresses.
    service_ips: BTreeMap<String, Vec<String>>,
}

impl NodeInfo {
    fn from_status(v: &Value) -> Self {
        let strings = |v: &Value| -> Vec<String> {
            v.as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str().map(|s| s.trim_end_matches('.').to_owned()))
                .filter(|s| !s.is_empty())
                .collect()
        };
        let me = &v["Self"];
        let tailnet = &v["CurrentTailnet"];
        let suffix = (tailnet["MagicDNSEnabled"].as_bool() != Some(false))
            .then(|| {
                tailnet["MagicDNSSuffix"]
                    .as_str()
                    .or(v["MagicDNSSuffix"].as_str())
            })
            .flatten()
            .map(|s| s.trim_end_matches('.').to_owned())
            .filter(|s| !s.is_empty());
        // `tailcfg.ServiceIPMappings` values of the `service-host` node
        // capability: `[{"svc:name": ["100.x.y.z", "fd7a:..."]}]`.
        let mut service_ips = BTreeMap::new();
        for m in me["CapMap"]["service-host"]
            .as_array()
            .into_iter()
            .flatten()
        {
            for (name, ips) in m.as_object().into_iter().flatten() {
                service_ips.insert(name.clone(), strings(ips));
            }
        }
        Self {
            dns_name: me["DNSName"]
                .as_str()
                .map(|s| s.trim_end_matches('.').to_owned())
                .filter(|s| !s.is_empty()),
            suffix,
            cert_domains: strings(&v["CertDomains"]),
            tags: strings(&me["Tags"]),
            service_ips,
        }
    }
}

/// tailscaled's serve configuration and advertised Services as last set.
#[derive(Debug, Default)]
struct Applied {
    done: Option<(Value, Vec<String>)>,
    /// What tailscaled last refused, and when.
    failed: Option<((Value, Vec<String>), Instant)>,
    error: Option<String>,
}

/// A workload to serve as a Tailscale Service.
#[derive(Debug)]
struct WantedService {
    project: Name,
    workload: Name,
    spec: ServiceSpec,
}

fn wanted_services(d: &Daemon) -> Vec<WantedService> {
    let mut out = Vec::new();
    for (project, p) in d.store.all().unwrap_or_default() {
        for w in p.workloads.values() {
            if let Some(spec) = &w.spec.service {
                out.push(WantedService {
                    project: project.clone(),
                    workload: w.spec.name.clone(),
                    spec: spec.clone(),
                });
            }
        }
    }
    out
}

/// The addresses of a workload's running instances (on their first network).
fn running_at(d: &Daemon, project: &Name, workload: &Name) -> Vec<IpAddr> {
    let rt = d.rt();
    let running = rt.instances.values().filter(|i| {
        i.belongs_to(project, workload) && i.status.state == InstanceState::Running && i.live()
    });
    running
        .filter_map(|i| i.nets.first().map(|n| IpAddr::V4(n.ip)))
        .collect()
}

fn strings(routes: &[IpNet]) -> Vec<String> {
    routes.iter().map(ToString::to_string).collect()
}

fn join(routes: &[IpNet]) -> String {
    strings(routes).join(",")
}

/// Routes to advertise: the host's IPv6 prefix, the only addresses
/// instances are reached at.
pub fn routes(d: &Daemon) -> Vec<IpNet> {
    vec![IpNet::V6(d.prefix6)]
}

async fn terminate(child: &mut Child) {
    if let Some(pid) = child.id().and_then(|p| i32::try_from(p).ok())
        && let Some(pid) = rustix::process::Pid::from_raw(pid)
    {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        if tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .is_ok()
        {
            return;
        }
    }
    let _ = child.kill().await;
}

/// Keep tailscaled running and its advertised routes current.
pub async fn run(d: Arc<Daemon>, _: crate::recovery::Recovered) {
    let Some(ts) = d.tailscale.as_ref() else {
        return;
    };
    let mut backoff = Duration::from_secs(1);
    loop {
        let mut daemon = match ts.spawn_tailscaled() {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("tailscale: {e:#}");
                ts.set_error(&e);
                return;
            }
        };
        tracing::info!(log = %ts.log.display(), "tailscale: started tailscaled");

        // Wait for its local API.
        for _ in 0..100 {
            if ts.socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut advertised = routes(&d);
        // Brought up (retried every poll until it works), then serving
        // once the node is running.
        let mut is_up = false;
        let mut applied = Applied::default();

        let exited = loop {
            tokio::select! {
                status = daemon.wait() => break status,
                () = ts.shutdown.notified() => {
                    terminate(&mut daemon).await;
                    tracing::info!("tailscale: stopped tailscaled");
                    ts.stopped.notify_one();
                    return;
                }
                () = tokio::time::sleep(POLL) => {}
            }
            if !is_up {
                match ts.up(&advertised).await {
                    Ok(()) => is_up = true,
                    Err(e) => {
                        let e = e.context("bringing the node up");
                        // Retried every poll: log each new error once.
                        if ts.status().error != Some(format!("{e:#}")) {
                            tracing::warn!("tailscale: {e:#}");
                        }
                        ts.set_error(&e);
                        continue;
                    }
                }
            }
            let want = routes(&d);
            if want != advertised {
                match ts.set_routes(&want).await {
                    Ok(()) => {
                        tracing::info!(routes = %join(&want), "tailscale: advertised routes");
                        advertised = want;
                    }
                    Err(e) => tracing::warn!("tailscale: advertising routes: {e:#}"),
                }
            }
            let before = ts.status();
            let node = match ts.poll(&advertised).await {
                Ok(node) => Some(node),
                Err(e) => {
                    ts.set_error(&e);
                    None
                }
            };
            let after = ts.status();
            if let Some(node) = node
                && after.state.as_deref() == Some("Running")
            {
                ts.sync_serve(&d, &node, &mut applied).await;
            }
            if after.state != before.state || after.auth_url != before.auth_url {
                match (&after.state, &after.auth_url) {
                    (Some(s), Some(url)) => {
                        tracing::info!(state = %s, "tailscale: log in at {url}");
                    }
                    (Some(s), None) => tracing::info!(
                        state = %s,
                        addresses = %after.addresses.join(", "),
                        "tailscale: state changed"
                    ),
                    _ => {}
                }
            }
            backoff = Duration::from_secs(1);
        };
        tracing::warn!(status = ?exited.ok(), "tailscale: tailscaled exited; restarting in {backoff:?}");
        ts.set_error(&anyhow::anyhow!("tailscaled exited; restarting"));
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(60));
        if d.shutting_down() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The model is `proofs/Ownlab/Serve.lean`.
    #[test]
    fn serves_as_the_model_says() {
        for line in include_str!("../testdata/serve.txt").lines().skip(2) {
            let (what, answers) = line.split_once(" = ").unwrap();
            let l: Vec<&str> = what.split(' ').collect();
            let mut got = Vec::new();
            if l[0] == "node" {
                let port = |s: &str| s.parse::<u16>().ok();
                let (registry, web) = (port(l[1]), port(l[2]));
                let s3 = free_s3_port(registry, web, port(l[3]));
                let config = localapi::https_proxies("n", &node_mounts(registry, web, s3));
                for (port, path) in [(1, "/"), (1, "/v2/"), (2, "/"), (2, "/v2/"), (3, "/")] {
                    let handlers = &config["Web"][format!("n:{port}")]["Handlers"];
                    let handler = [path, "/"].into_iter().find_map(|p| handlers.get(p));
                    let to = handler.map_or("", |h| h["Proxy"].as_str().unwrap());
                    let to = to.trim_start_matches("http://").trim_end_matches("/v2");
                    let servers = [
                        ("registry", crate::registry::LISTEN.to_string()),
                        ("console", crate::web::LISTEN.to_string()),
                        ("s3", ownlab_net::S3_IP.to_string()),
                    ];
                    let server = servers.iter().find(|(_, a)| a == to);
                    got.push(server.map_or("none", |(name, _)| name).to_owned());
                }
            } else {
                // Each endpoint's relay, as the address that has its number.
                let mut targets = Vec::new();
                let mut services = serde_json::Map::new();
                for s in &l[1..] {
                    let (name, owner) = s.split_once('@').unwrap();
                    let (owner, endpoints) = owner.split_once('[').unwrap();
                    let endpoints = endpoints.trim_end_matches(']').split(',');
                    let endpoints: Vec<_> = endpoints
                        .filter(|e| *e != "none")
                        .map(|e| {
                            let e: ownlab_api::net::ServiceEndpoint = e.parse().unwrap();
                            targets.push(format!("{owner}:{}", e.target));
                            let relay = u16::try_from(targets.len() - 1).unwrap();
                            localapi::ServiceEndpoint {
                                mode: e.mode,
                                port: e.port,
                                target: SocketAddr::from(([127, 0, 0, 1], relay)),
                            }
                        })
                        .collect();
                    services.insert(name.into(), localapi::service_config(name, &endpoints, &[]));
                }
                for name in ["a", "b", "c"] {
                    for port in [80, 443] {
                        let service = services.get(name).unwrap_or(&Value::Null);
                        let tcp = &service["TCP"][port.to_string()];
                        let web = &service["Web"][format!("{name}:{port}")]["Handlers"]["/"];
                        let (mode, to) = if let Some(to) = tcp["TCPForward"].as_str() {
                            ("tcp", to)
                        } else if let Some(to) = web["Proxy"].as_str() {
                            let https = tcp["HTTPS"] == true;
                            (if https { "https" } else { "http" }, to)
                        } else {
                            got.push("none".into());
                            continue;
                        };
                        let relay: usize = to.rsplit(':').next().unwrap().parse().unwrap();
                        got.push(format!("{mode}:{}", targets[relay]));
                    }
                }
            }
            assert_eq!(got.join(" "), answers, "{line}");
        }
    }

    #[test]
    fn node_info_from_status() {
        let v = json!({
            "CertDomains": ["ownlab.tail1.ts.net"],
            "MagicDNSSuffix": "tail1.ts.net",
            "CurrentTailnet": { "MagicDNSSuffix": "tail1.ts.net", "MagicDNSEnabled": true },
            "Self": {
                "DNSName": "ownlab.tail1.ts.net.",
                "Tags": ["tag:ownlab"],
                "CapMap": { "service-host": [
                    { "svc:grafana": ["100.100.1.2", "fd7a:115c:a1e0::1"] }
                ] }
            }
        });
        let n = NodeInfo::from_status(&v);
        assert_eq!(n.dns_name.as_deref(), Some("ownlab.tail1.ts.net"));
        assert_eq!(n.suffix.as_deref(), Some("tail1.ts.net"));
        assert_eq!(n.cert_domains, ["ownlab.tail1.ts.net"]);
        assert_eq!(n.tags, ["tag:ownlab"]);
        assert_eq!(
            n.service_ips["svc:grafana"],
            ["100.100.1.2", "fd7a:115c:a1e0::1"]
        );

        // Before login, or with MagicDNS off.
        let n = NodeInfo::from_status(&json!({
            "CurrentTailnet": { "MagicDNSSuffix": "tail1.ts.net", "MagicDNSEnabled": false },
            "Self": { "DNSName": "" }
        }));
        assert!(n.dns_name.is_none() && n.suffix.is_none() && n.tags.is_empty());
        assert!(n.service_ips.is_empty());
    }
}
