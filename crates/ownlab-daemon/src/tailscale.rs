//! Tailscale integration: the daemon runs its own `tailscaled` inside its
//! network namespace and makes it a subnet router for the instance address
//! pool.
//!
//! - tailscaled's TUN device (`tailscale0`) lives in ownlab's namespace, so
//!   it needs no privileges and never touches the host's network or the
//!   host's own Tailscale node.
//! - The node advertises the instance address pool. Approving the route in
//!   the admin console makes instances routable from the tailnet, but the
//!   firewall only lets through ports listed in a workload's `tailnet`.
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
//! - ownlab configures tailscaled through its `LocalAPI` (see [`localapi`]);
//!   it doesn't run the `tailscale` CLI.

mod localapi;

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use ipnet::Ipv4Net;
use ownlab_api::status::TailscaleStatus;
use tokio::process::{Child, Command};
use tokio::sync::Notify;

use crate::daemon::Daemon;
use crate::paths::{Config, TailscaleSettings};

const POLL: Duration = Duration::from_secs(3);
/// How often to retry serving the registry (e.g. until HTTPS certificates
/// are enabled for the tailnet).
const SERVE_RETRY: Duration = Duration::from_secs(60);

/// The registry's serve setup.
#[derive(Debug, Default)]
struct ServeStatus {
    /// The registry's host name on the tailnet, once served.
    host: Option<String>,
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
    /// The tailnet HTTPS port to serve the registry on, if any.
    registry_port: Option<u16>,
    serve: Mutex<ServeStatus>,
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
            settings,
            registry_port: cfg.registry_tailnet_port(),
            serve: Mutex::default(),
            shutdown: Notify::new(),
            stopped: Notify::new(),
        })
    }

    pub fn status(&self) -> TailscaleStatus {
        self.lock().clone()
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

    /// Why the registry isn't on the tailnet, if it should be.
    pub fn registry_error(&self) -> Option<String> {
        let serve = self.serve_lock();
        match (&serve.error, self.registry_port, &serve.host) {
            (Some(e), _, _) => Some(e.clone()),
            (None, Some(_), None) => Some("waiting for the tailnet connection".into()),
            _ => None,
        }
    }

    /// Serve the registry over HTTPS on the tailnet, or clear what an
    /// earlier configuration served. Returns whether it's done (not to be
    /// retried).
    async fn configure_serve(&self, dns_name: Option<&str>) -> bool {
        let Some(port) = self.registry_port else {
            // Only ownlab uses this tailscaled: nothing else to keep.
            let _ = self.api.set_serve_config(&serde_json::json!({})).await;
            return true;
        };
        let Some(dns) = dns_name else {
            self.serve_lock().error =
                Some("the node has no DNS name; enable MagicDNS for the tailnet".into());
            return false;
        };
        let result = self.serve_registry(dns, port).await;
        let mut serve = self.serve_lock();
        match result {
            Ok(()) => {
                let host = if port == 443 {
                    dns.to_owned()
                } else {
                    format!("{dns}:{port}")
                };
                tracing::info!(%host, "tailscale: serving the registry");
                serve.host = Some(host);
                serve.error = None;
                true
            }
            Err(e) => {
                let e = format!("serving the registry on the tailnet: {e:#}");
                if serve.error.as_ref() != Some(&e) {
                    tracing::warn!("tailscale: {e}");
                }
                serve.host = None;
                serve.error = Some(e);
                false
            }
        }
    }

    async fn serve_registry(&self, dns: &str, port: u16) -> Result<()> {
        // Without certificates tailscaled would accept the configuration
        // but fail every TLS handshake.
        let st = self.api.status().await?;
        let has_cert = st["CertDomains"]
            .as_array()
            .is_some_and(|d| d.iter().any(|d| d.as_str() == Some(dns)));
        if !has_cert {
            anyhow::bail!(
                "the tailnet needs HTTPS certificates enabled (under DNS in the admin console)"
            );
        }
        let target = format!("http://{}", crate::registry::LISTEN);
        self.api
            .set_serve_config(&localapi::https_proxy(dns, port, &target))
            .await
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
    async fn up(&self, routes: &[Ipv4Net]) -> Result<()> {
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

    async fn set_routes(&self, routes: &[Ipv4Net]) -> Result<()> {
        self.api.set_routes(&strings(routes)).await
    }

    async fn poll(&self, routes: &[Ipv4Net]) -> Result<()> {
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
        let mut st = self.lock();
        *st = TailscaleStatus {
            enabled: true,
            state: nonempty(&v["BackendState"]),
            auth_url: nonempty(&v["AuthURL"]),
            hostname: nonempty(&me["HostName"]),
            dns_name: nonempty(&me["DNSName"]),
            addresses,
            advertised_routes: routes.iter().map(ToString::to_string).collect(),
            approved_routes: approved,
            error: None,
        };
        Ok(())
    }

    fn set_error(&self, e: &anyhow::Error) {
        let mut st = self.lock();
        st.error = Some(format!("{e:#}"));
    }
}

fn strings(routes: &[Ipv4Net]) -> Vec<String> {
    routes.iter().map(ToString::to_string).collect()
}

fn join(routes: &[Ipv4Net]) -> String {
    strings(routes).join(",")
}

/// Routes to advertise: the instance address pool, plus any network subnet
/// outside it.
pub fn routes(d: &Daemon) -> Vec<Ipv4Net> {
    let pool: Ipv4Net = ownlab_net::ipam::DEFAULT_POOL.parse().expect("valid pool");
    let mut out = vec![pool];
    for p in d.store.projects().unwrap_or_default() {
        if let Ok(proj) = d.store.load_project(&p) {
            for net in proj.networks.values() {
                if !pool.contains(&net.subnet) {
                    out.push(net.subnet);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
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
pub async fn run(d: Arc<Daemon>) {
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
        // Brought up (retried every poll until it works), then the registry
        // is served once the node is running.
        let mut is_up = false;
        let mut served = false;
        let mut serve_tried: Option<std::time::Instant> = None;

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
            if let Err(e) = ts.poll(&advertised).await {
                ts.set_error(&e);
            }
            let after = ts.status();
            if !served
                && after.state.as_deref() == Some("Running")
                && serve_tried.is_none_or(|t| t.elapsed() >= SERVE_RETRY)
            {
                serve_tried = Some(std::time::Instant::now());
                served = ts.configure_serve(after.dns_name.as_deref()).await;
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
