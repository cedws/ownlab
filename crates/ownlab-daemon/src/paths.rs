//! Filesystem layout and daemon configuration.
//!
//! ```text
//! $XDG_DATA_HOME/ownlab/          (data_dir)
//!   ownlab.redb                   state database
//!   keys/                       identity signing key, S3 admin credentials
//!   images/                     OCI (EROFS) and VM base images
//!   volumes/<project>/<name>.ext4
//!   volumes/<project>/.trash/<id>.ext4   deleted volumes, until purged
//!   vms/<project>/<workload>/<slot>.qcow2
//!   scratch/<instance>.ext4     ephemeral, deleted with the instance
//!   buckets/<project>/<name>/   S3 objects
//!   buckets/.trash/<project>/<id>/       deleted buckets, until purged
//!   registry/                   the built-in OCI registry (when enabled)
//!   logs/<project>/<workload>/<instance>/{console,serial}.log
//! $XDG_RUNTIME_DIR/ownlab/        (runtime_dir)
//!   ownlab.sock                   API socket
//!   daemon.lock                 held by the running daemon
//!   host.sock, ingress.sock     supervisor <-> daemon (published ports)
//!   initrd.cpio, resolv.conf
//!   instances/<name>/           cloud-hypervisor sockets
//! $XDG_CONFIG_HOME/ownlab/config.toml
//! ```

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use bytesize::ByteSize;
use ownlab_api::name::Name;
use serde::{Deserialize, Serialize};

/// `config.toml`. Every field is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Guest kernel for containers (uncompressed `Image` / `vmlinux`). When
    /// unset, a pinned ownlab-kernel release is downloaded on first use.
    pub kernel: Option<PathBuf>,
    /// `/lib/modules/<version>` matching `kernel` (for erofs, overlay,
    /// vsock if they are modules). Ignored without `kernel`.
    pub kernel_modules: Option<PathBuf>,
    /// UEFI firmware for full VMs (`CLOUDHV_EFI.fd` / `CLOUDHV.fd`). When
    /// unset, a pinned cloud-hypervisor edk2 release is downloaded on first
    /// use.
    pub firmware: Option<PathBuf>,
    /// OIDC issuer URL put into identity tokens.
    pub issuer: Option<String>,
    /// Tailnet HTTPS port the S3 endpoint is served on, for operators'
    /// S3 clients (0: not served). It needs `[tailscale]`; it is never
    /// published on the host. Workloads reach S3 inside their project.
    pub s3_port: Option<u16>,
    /// Host address published ports bind to by default.
    pub bind: Option<IpAddr>,
    /// The IPv6 prefix instances get addresses from (a /64 per project),
    /// e.g. `fd12:3456:789a::/48`. Instances reach each other and are
    /// reached from the tailnet over IPv6; the node advertises this one
    /// route. Defaults to a random unique local /48, chosen once and kept
    /// in `keys/`. Changing it moves every project (on restart).
    pub ipv6_prefix: Option<ipnet::Ipv6Net>,
    /// Explicit paths of external tools (otherwise looked up in `PATH`).
    pub tools: ToolSettings,
    pub tailscale: TailscaleSettings,
    pub metrics: MetricsSettings,
    pub registry: RegistrySettings,
    pub web: WebSettings,
    pub mcp: McpSettings,
    pub limits: LimitSettings,
}

/// `[limits]`: what one project may take of the host, so that there is
/// something left for the others.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitSettings {
    /// Disk space for each project (see [`crate::quota`]). No limit by
    /// default.
    #[serde(with = "ownlab_api::size::option")]
    pub project_disk: Option<ByteSize>,
    /// Projects with a limit of their own.
    pub project_disks: BTreeMap<Name, ByteSize>,
}

/// `[mcp]`: the Model Context Protocol server for AI agents. It is part of
/// the web console, at `/mcp`, and access to it is approved there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpSettings {
    pub enabled: bool,
}

/// `[web]`: the web console. It is served on the tailnet over HTTPS (on the
/// node's name, with passkey sign-in), and until the node has joined a
/// tailnet, a setup page with the login link is served over HTTP on the
/// host's network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebSettings {
    /// Defaults to true when `[tailscale]` is enabled; the console needs it.
    pub enabled: Option<bool>,
    /// Host port of the setup page. Defaults to 8090; 0 disables it.
    pub setup_port: Option<u16>,
    /// Host address the setup page binds to. Defaults to all (`0.0.0.0`).
    pub setup_bind: Option<IpAddr>,
    /// The tailnet HTTPS port. Defaults to 443 (shared with the registry,
    /// which keeps `/v2/`).
    pub tailnet_port: Option<u16>,
}

/// `[registry]`: a built-in OCI registry to push images to (from CI) and
/// run them from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistrySettings {
    pub enabled: bool,
    /// Host port it is published on. Defaults to 5000; 0 publishes it only
    /// on the tailnet.
    pub port: Option<u16>,
    /// Host address it binds to. Defaults to `bind` (itself `127.0.0.1`).
    pub bind: Option<IpAddr>,
    /// Serve it on the tailnet too, over HTTPS with the node's certificate
    /// (tailscaled's serve; the tailnet needs HTTPS enabled). Defaults to
    /// true when `[tailscale]` is enabled.
    pub tailnet: Option<bool>,
    /// The tailnet HTTPS port. Defaults to 443.
    pub tailnet_port: Option<u16>,
    /// Allow pulls without a token.
    pub anonymous_pull: bool,
}

/// `[metrics]`: push OpenTelemetry metrics over OTLP/HTTP.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsSettings {
    /// Collector base URL, e.g. `http://localhost:4318`; metrics are posted
    /// to `<url>/v1/metrics`. Without it, metrics are exported only if the
    /// standard `OTEL_EXPORTER_OTLP_ENDPOINT` (or `..._METRICS_ENDPOINT`)
    /// variable is set. Headers and other options come from the standard
    /// `OTEL_EXPORTER_OTLP_*` variables.
    pub otlp_endpoint: Option<String>,
    /// How often metrics are sampled and exported. Defaults to 60s.
    pub interval: Option<ownlab_api::resource::Duration>,
}

/// `[tailscale]`: join a tailnet as a subnet router for instances.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TailscaleSettings {
    pub enabled: bool,
    /// Node name on the tailnet. Defaults to `ownlab`.
    pub hostname: Option<String>,
    /// File holding a Tailscale auth key. Without one, `ownlab tailnet status`
    /// shows a login URL.
    pub auth_key_file: Option<PathBuf>,
    /// Coordination server (e.g. Headscale). Defaults to Tailscale's.
    pub login_server: Option<String>,
    /// ACL tags the node advertises (`tag:<name>`), so the tailnet policy can
    /// grant access to it and auto-approve its routes. The auth key, or the
    /// user who logs in, must be allowed to apply them (`tagOwners`).
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolSettings {
    pub cloud_hypervisor: Option<PathBuf>,
    /// `ip` and `nft` are no longer used (ownlab talks to the kernel
    /// directly), nor is `tailscale` (ownlab uses tailscaled's `LocalAPI`);
    /// accepted so that existing config files keep working.
    pub nft: Option<PathBuf>,
    pub ip: Option<PathBuf>,
    pub tailscale: Option<PathBuf>,
    pub mkfs_erofs: Option<PathBuf>,
    pub mkfs_ext4: Option<PathBuf>,
    pub qemu_img: Option<PathBuf>,
    pub genisoimage: Option<PathBuf>,
    pub tailscaled: Option<PathBuf>,
}

/// Resolved paths of external tools.
#[derive(Debug, Clone)]
pub struct Tools {
    pub cloud_hypervisor: PathBuf,
    pub mkfs_erofs: PathBuf,
    pub mkfs_ext4: PathBuf,
    pub qemu_img: PathBuf,
    pub genisoimage: PathBuf,
    pub tailscaled: PathBuf,
}

/// Resolved daemon configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub config_file: PathBuf,
    pub socket: PathBuf,
    pub settings: Settings,
    pub tools: Tools,
    /// Lowest host port the supervisor may bind
    /// (`net.ipv4.ip_unprivileged_port_start` of the host's namespace).
    pub unprivileged_port_start: u16,
}

impl Settings {
    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| {
            let hint = if e.message().contains("unknown field `pasta`") {
                "\nownlab no longer uses pasta (it has a built-in egress relay); delete the \
                 `pasta` line"
            } else {
                ""
            };
            anyhow::anyhow!("{e}{hint}")
        })
    }
}

impl Tools {
    pub fn find(t: &ToolSettings) -> Self {
        Self {
            cloud_hypervisor: tool(t.cloud_hypervisor.as_ref(), &["cloud-hypervisor"]),
            mkfs_erofs: tool(t.mkfs_erofs.as_ref(), &["mkfs.erofs"]),
            mkfs_ext4: tool(t.mkfs_ext4.as_ref(), &["mkfs.ext4"]),
            qemu_img: tool(t.qemu_img.as_ref(), &["qemu-img"]),
            genisoimage: tool(
                t.genisoimage.as_ref(),
                &["genisoimage", "mkisofs", "xorrisofs"],
            ),
            tailscaled: tool(t.tailscaled.as_ref(), &["tailscaled"]),
        }
    }
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")?
        .to_string_lossy()
        .split(':')
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

fn tool(explicit: Option<&PathBuf>, names: &[&str]) -> PathBuf {
    if let Some(p) = explicit {
        return p.clone();
    }
    names
        .iter()
        .find_map(|n| which(n))
        .unwrap_or_else(|| PathBuf::from(names[0]))
}

impl Config {
    /// Fill in XDG defaults for anything not given explicitly and read
    /// `config.toml` if present.
    pub fn resolve(
        data_dir: Option<PathBuf>,
        config_file: Option<PathBuf>,
        socket: Option<PathBuf>,
    ) -> Result<Self> {
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
        let xdg = |var: &str, fallback: &Path| {
            std::env::var_os(var)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| fallback.to_path_buf())
                .join("ownlab")
        };

        let data_dir = data_dir.unwrap_or_else(|| xdg("XDG_DATA_HOME", &home.join(".local/share")));
        let runtime_dir = ownlab_client::default_runtime_dir();
        let explicit_config = config_file.is_some();
        let config_file = config_file
            .unwrap_or_else(|| xdg("XDG_CONFIG_HOME", &home.join(".config")).join("config.toml"));
        let socket = socket.unwrap_or_else(|| runtime_dir.join("ownlab.sock"));

        let settings: Settings = match std::fs::read_to_string(&config_file) {
            Ok(s) => {
                Settings::parse(&s).with_context(|| format!("parsing {}", config_file.display()))?
            }
            // Only the default location is optional.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit_config => {
                Settings::default()
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", config_file.display())),
        };
        let tools = Tools::find(&settings.tools);

        // Read before the daemon enters namespaces of its own.
        let unprivileged_port_start =
            std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(1024);

        Ok(Self {
            data_dir,
            runtime_dir,
            config_file,
            socket,
            settings,
            tools,
            unprivileged_port_start,
        })
    }

    /// What a daemon started with `settings` would run with, if it could
    /// start.
    pub fn with_settings(&self, settings: Settings) -> Result<Self> {
        let cfg = Self {
            tools: Tools::find(&settings.tools),
            settings,
            ..self.clone()
        };
        cfg.check_required_tools()?;
        cfg.check_guest_artifacts()?;
        cfg.check_ipv6_prefix()?;
        Ok(cfg)
    }

    pub fn check_ipv6_prefix(&self) -> Result<()> {
        if let Some(p) = self.settings.ipv6_prefix {
            anyhow::ensure!(
                p.prefix_len() <= 56,
                "ipv6_prefix {p} is too small: projects need a /64 each (use /56 or larger)"
            );
        }
        Ok(())
    }

    /// Create the runtime and data directories readable only by the current
    /// user (they hold sockets, keys, and secrets), and refuse to use them
    /// if someone else owns them.
    pub fn ensure_private_dirs(&self) -> Result<()> {
        ensure_private_dir(&self.runtime_dir)?;
        ensure_private_dir(&self.data_dir)
    }

    /// Take the runtime directory for this daemon. The lock lasts as long
    /// as the returned file is open.
    pub fn lock_runtime_dir(&self) -> Result<std::fs::File> {
        let path = self.runtime_dir.join("daemon.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(file),
            Err(rustix::io::Errno::WOULDBLOCK) => bail!(
                "another ownlab daemon is using {} (its API socket may be elsewhere); \
                 stop it, or give this daemon its own XDG_RUNTIME_DIR",
                self.runtime_dir.display()
            ),
            Err(e) => Err(e).with_context(|| format!("locking {}", path.display())),
        }
    }

    /// Fail early on configured guest files that don't exist, rather than
    /// when the first instance boots.
    pub fn check_guest_artifacts(&self) -> Result<()> {
        let s = &self.settings;
        for (key, path, dir) in [
            ("kernel", &s.kernel, false),
            ("kernel_modules", &s.kernel_modules, true),
            ("firmware", &s.firmware, false),
        ] {
            let Some(path) = path else { continue };
            let ok = if dir { path.is_dir() } else { path.is_file() };
            if !ok {
                bail!(
                    "`{key}` in {} is {}, which is not {}",
                    self.config_file.display(),
                    path.display(),
                    if dir { "a directory" } else { "a file" }
                );
            }
        }
        if s.kernel.is_none() && s.kernel_modules.is_some() {
            tracing::warn!(
                "`kernel_modules` in {} is ignored without `kernel`: the default guest kernel \
                 has everything built in",
                self.config_file.display()
            );
        }
        Ok(())
    }

    /// Every cloud-hypervisor process is sandboxed with Landlock, so it can
    /// only open the files of its own VM. Fail early if the kernel can't.
    pub fn check_landlock() -> Result<()> {
        if !ownlab_vmm::landlock_supported() {
            bail!(
                "Landlock is not enabled in this kernel (needs Linux 5.13+ with \
                 `landlock` in /sys/kernel/security/lsm); ownlab sandboxes every \
                 cloud-hypervisor process with it"
            );
        }
        Ok(())
    }

    /// Fail early if tools the daemon can't start without are missing.
    pub fn check_required_tools(&self) -> Result<()> {
        let t = &self.tools;
        let mut required = vec![
            ("cloud-hypervisor", &t.cloud_hypervisor),
            ("mkfs.erofs", &t.mkfs_erofs),
            ("mkfs.ext4", &t.mkfs_ext4),
        ];
        if self.settings.tailscale.enabled {
            required.push(("tailscaled", &t.tailscaled));
        }
        let missing: Vec<String> = required
            .iter()
            .filter(|(_, p)| !p.is_file())
            .map(|(n, _)| (*n).to_owned())
            .collect();
        if !missing.is_empty() {
            bail!(
                "missing required tools: {} (install them or set [tools] paths in {})",
                missing.join(", "),
                self.config_file.display()
            );
        }
        Ok(())
    }

    /// What ownlab itself logs (see [`crate::syslog`]).
    pub fn system_log(&self) -> PathBuf {
        self.data_dir.join("system.log")
    }
    pub fn database(&self) -> PathBuf {
        self.data_dir.join("ownlab.redb")
    }
    pub fn keys_dir(&self) -> PathBuf {
        self.data_dir.join("keys")
    }
    pub fn images_dir(&self) -> PathBuf {
        self.data_dir.join("images")
    }
    pub fn volumes_dir(&self) -> PathBuf {
        self.data_dir.join("volumes")
    }
    pub fn buckets_dir(&self) -> PathBuf {
        self.data_dir.join("buckets")
    }
    pub fn scratch_dir(&self) -> PathBuf {
        self.data_dir.join("scratch")
    }
    /// Snapshots, and where instances' VMMs write new ones.
    pub fn snapshots_dir(&self) -> PathBuf {
        self.data_dir.join("snapshots")
    }
    pub fn snapshot_dir(&self, project: &str, name: &str) -> PathBuf {
        self.snapshots_dir().join(project).join(name)
    }
    pub fn snapshot_staging_dir(&self, instance: &str) -> PathBuf {
        self.snapshots_dir().join(".staging").join(instance)
    }
    pub fn vm_disk(&self, project: &str, workload: &str, slot: u32) -> PathBuf {
        self.vm_dir(project, workload).join(format!("{slot}.qcow2"))
    }
    /// Where a VM's slot keeps its addresses.
    pub fn vm_lease(&self, project: &str, workload: &str, slot: u32) -> PathBuf {
        self.vm_dir(project, workload)
            .join(format!("{slot}.net.json"))
    }
    pub fn vms_dir(&self) -> PathBuf {
        self.data_dir.join("vms")
    }
    pub fn vm_dir(&self, project: &str, workload: &str) -> PathBuf {
        self.vms_dir().join(project).join(workload)
    }
    pub fn log_dir(&self, project: &str, workload: &str, instance: &str) -> PathBuf {
        self.data_dir
            .join("logs")
            .join(project)
            .join(workload)
            .join(instance)
    }
    pub fn instance_dir(&self, name: &str) -> PathBuf {
        self.runtime_dir.join("instances").join(name)
    }
    pub fn host_socket(&self) -> PathBuf {
        self.runtime_dir.join("host.sock")
    }
    pub fn ingress_socket(&self) -> PathBuf {
        self.runtime_dir.join("ingress.sock")
    }
    /// The supervisor opens host sockets for the egress relay here.
    pub fn uplink_socket(&self) -> PathBuf {
        self.runtime_dir.join("uplink.sock")
    }
    pub fn initrd(&self) -> PathBuf {
        self.runtime_dir.join("initrd.cpio")
    }
    pub fn resolv_conf(&self) -> PathBuf {
        self.runtime_dir.join("resolv.conf")
    }
    pub fn issuer(&self) -> String {
        self.settings
            .issuer
            .clone()
            .unwrap_or_else(|| "http://metadata.ownlab.internal".into())
    }
    pub fn registry_dir(&self) -> PathBuf {
        self.data_dir.join("registry")
    }
    /// Host port of the registry (0: not published on the host, or the
    /// registry is disabled).
    pub fn registry_port(&self) -> u16 {
        let r = &self.settings.registry;
        if r.enabled { r.port.unwrap_or(5000) } else { 0 }
    }
    pub fn registry_bind(&self) -> IpAddr {
        self.settings
            .registry
            .bind
            .unwrap_or_else(|| self.default_bind())
    }
    /// The tailnet HTTPS port the registry is served on, if it is.
    pub fn registry_tailnet_port(&self) -> Option<u16> {
        let r = &self.settings.registry;
        let on = r.enabled && self.settings.tailscale.enabled && r.tailnet.unwrap_or(true);
        on.then(|| r.tailnet_port.unwrap_or(443))
    }
    /// Whether the web console is on (it needs `[tailscale]`).
    pub fn web_enabled(&self) -> bool {
        self.settings.tailscale.enabled && self.settings.web.enabled.unwrap_or(true)
    }
    /// The tailnet HTTPS port the web console is served on, if it is.
    pub fn web_tailnet_port(&self) -> Option<u16> {
        self.web_enabled()
            .then(|| self.settings.web.tailnet_port.unwrap_or(443))
    }
    /// Host port of the setup page (0: not published).
    pub fn web_setup_port(&self) -> u16 {
        if self.web_enabled() {
            self.settings.web.setup_port.unwrap_or(8090)
        } else {
            0
        }
    }
    pub fn web_setup_bind(&self) -> IpAddr {
        self.settings
            .web
            .setup_bind
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }
    /// The tailnet port to serve S3 on, if any.
    pub fn s3_tailnet_port(&self) -> Option<u16> {
        let port = self.settings.s3_port.unwrap_or(9000);
        (self.settings.tailscale.enabled && port != 0).then_some(port)
    }
    pub fn default_bind(&self) -> IpAddr {
        self.settings
            .bind
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    }
}

/// Create `dir` (and missing parents) with mode 0700, or check that an
/// existing `dir` is ours and tighten its mode to 0700.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))?;
    let meta =
        std::fs::symlink_metadata(dir).with_context(|| format!("inspecting {}", dir.display()))?;
    let uid = rustix::process::getuid().as_raw();
    if !meta.is_dir() || meta.uid() != uid {
        bail!(
            "{} is not a directory owned by the current user (uid {uid}); refusing to use it",
            dir.display()
        );
    }
    if meta.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting permissions of {}", dir.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod private_dir_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn creates_and_tightens_private_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a/b");
        ensure_private_dir(&dir).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);

        let file = tmp.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert!(ensure_private_dir(&file).is_err());
    }
}
