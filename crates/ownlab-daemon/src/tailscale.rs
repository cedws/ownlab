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

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::Ipv4Net;
use ownlab_api::status::TailscaleStatus;
use tokio::process::{Child, Command};
use tokio::sync::Notify;

use crate::daemon::Daemon;
use crate::paths::{Config, TailscaleSettings};

const POLL: Duration = Duration::from_secs(3);

#[derive(Debug)]
pub struct Tailscale {
    settings: TailscaleSettings,
    tailscaled: PathBuf,
    cli_bin: PathBuf,
    socket: PathBuf,
    state_dir: PathBuf,
    log: PathBuf,
    status: Mutex<TailscaleStatus>,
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
            cli_bin: cfg.tools.tailscale.clone(),
            socket: cfg.runtime_dir.join("tailscaled.sock"),
            state_dir: cfg.data_dir.join("tailscale"),
            log: cfg.data_dir.join("logs").join("tailscaled.log"),
            status: Mutex::new(TailscaleStatus {
                enabled: true,
                ..TailscaleStatus::default()
            }),
            settings,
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

    fn cli(&self) -> Command {
        let mut c = Command::new(&self.cli_bin);
        // Tailscale ships one binary that picks its role from argv[0]
        // (`tailscale` may be a link to `tailscaled`, possibly behind a
        // wrapper script); `TS_BE_CLI` forces the CLI either way.
        c.arg0("tailscale").env("TS_BE_CLI", "1");
        c.arg(format!("--socket={}", self.socket.display()));
        c.stdin(Stdio::null());
        c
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

    /// `tailscale up` with ownlab's settings. Without an auth key it waits for
    /// an interactive login, so it runs in the background; the login URL
    /// shows up in `status`.
    fn spawn_up(&self, routes: &[Ipv4Net]) -> Result<Child> {
        let mut c = self.cli();
        c.args([
            "up",
            "--reset",
            "--netfilter-mode=off",
            "--snat-subnet-routes=false",
            "--accept-dns=false",
            "--accept-routes=false",
        ])
        .arg(format!("--hostname={}", self.hostname()))
        .arg(format!("--advertise-routes={}", join(routes)));
        if let Some(file) = &self.settings.auth_key_file {
            c.arg(format!("--auth-key=file:{}", file.display()));
        }
        if let Some(url) = &self.settings.login_server {
            c.arg(format!("--login-server={url}"));
        }
        let log = std::fs::OpenOptions::new().append(true).open(&self.log)?;
        c.stdout(log.try_clone()?)
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .context("running tailscale up")
    }

    async fn set_routes(&self, routes: &[Ipv4Net]) -> Result<()> {
        let out = self
            .cli()
            .arg("set")
            .arg(format!("--advertise-routes={}", join(routes)))
            .output()
            .await?;
        if !out.status.success() {
            bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    }

    async fn poll(&self, routes: &[Ipv4Net]) -> Result<()> {
        let out = self.cli().args(["status", "--json"]).output().await?;
        let v: serde_json::Value = serde_json::from_slice(&out.stdout)
            .with_context(|| String::from_utf8_lossy(&out.stderr).trim().to_owned())?;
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

fn join(routes: &[Ipv4Net]) -> String {
    routes
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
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
        let mut up = match ts.spawn_up(&advertised) {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!("tailscale: {e:#}");
                ts.set_error(&e);
                None
            }
        };

        let exited = loop {
            tokio::select! {
                status = daemon.wait() => break status,
                () = ts.shutdown.notified() => {
                    if let Some(mut c) = up.take() {
                        let _ = c.kill().await;
                    }
                    terminate(&mut daemon).await;
                    tracing::info!("tailscale: stopped tailscaled");
                    ts.stopped.notify_one();
                    return;
                }
                () = tokio::time::sleep(POLL) => {}
            }
            if let Some(c) = up.as_mut()
                && let Ok(Some(status)) = c.try_wait()
            {
                if !status.success() {
                    tracing::warn!(
                        "tailscale: `tailscale up` failed ({status}); see {}",
                        ts.log.display()
                    );
                }
                up = None;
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
        if let Some(mut c) = up.take() {
            let _ = c.kill().await;
        }
        tracing::warn!(status = ?exited.ok(), "tailscale: tailscaled exited; restarting in {backoff:?}");
        ts.set_error(&anyhow::anyhow!("tailscaled exited; restarting"));
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(60));
        if d.shutting_down() {
            return;
        }
    }
}
