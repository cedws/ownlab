//! Filesystem layout and daemon configuration.
//!
//! ```text
//! $XDG_DATA_HOME/ownlab/          (data_dir)
//!   ownlab.redb                   state database
//!   keys/                       identity signing key, S3 admin credentials
//!   images/                     OCI (EROFS) and VM base images
//!   volumes/<project>/<name>.ext4
//!   vms/<project>/<workload>/<slot>.qcow2
//!   scratch/<instance>.ext4     ephemeral, deleted with the instance
//!   buckets/<project>/<name>/   S3 objects
//!   logs/<project>/<workload>/<instance>/{console,serial}.log
//! $XDG_RUNTIME_DIR/ownlab/        (runtime_dir)
//!   ownlab.sock                   API socket
//!   daemon.lock                 held by the running daemon
//!   host.sock, ingress.sock     supervisor <-> daemon (published ports)
//!   initrd.cpio, resolv.conf
//!   instances/<name>/           cloud-hypervisor sockets
//! $XDG_CONFIG_HOME/ownlab/config.toml
//! ```

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

/// `config.toml`. Every field is optional.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Guest kernel for containers (uncompressed `Image` / `vmlinux`).
    pub kernel: Option<PathBuf>,
    /// `/lib/modules/<version>` matching the kernel (for erofs, overlay,
    /// vsock if they are modules).
    pub kernel_modules: Option<PathBuf>,
    /// UEFI firmware for full VMs (`CLOUDHV_EFI.fd` / `CLOUDHV.fd`). When
    /// unset, a pinned cloud-hypervisor edk2 release is downloaded on first
    /// use.
    pub firmware: Option<PathBuf>,
    /// OIDC issuer URL put into identity tokens.
    pub issuer: Option<String>,
    /// Host port where the S3 endpoint is published (0 disables).
    pub s3_port: Option<u16>,
    /// Host address published ports bind to by default.
    pub bind: Option<IpAddr>,
    /// Explicit paths of external tools (otherwise looked up in `PATH`).
    pub tools: ToolSettings,
    pub tailscale: TailscaleSettings,
    pub metrics: MetricsSettings,
}

/// `[metrics]`: push OpenTelemetry metrics over OTLP/HTTP.
#[derive(Debug, Clone, Default, Deserialize)]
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
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TailscaleSettings {
    pub enabled: bool,
    /// Node name on the tailnet. Defaults to `ownlab`.
    pub hostname: Option<String>,
    /// File holding a Tailscale auth key. Without one, `ownlab tailscale`
    /// shows a login URL.
    pub auth_key_file: Option<PathBuf>,
    /// Coordination server (e.g. Headscale). Defaults to Tailscale's.
    pub login_server: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolSettings {
    pub cloud_hypervisor: Option<PathBuf>,
    pub nft: Option<PathBuf>,
    pub ip: Option<PathBuf>,
    pub mkfs_erofs: Option<PathBuf>,
    pub mkfs_ext4: Option<PathBuf>,
    pub qemu_img: Option<PathBuf>,
    pub genisoimage: Option<PathBuf>,
    pub tailscale: Option<PathBuf>,
    pub tailscaled: Option<PathBuf>,
}

/// Resolved paths of external tools.
#[derive(Debug, Clone)]
pub struct Tools {
    pub cloud_hypervisor: PathBuf,
    pub nft: PathBuf,
    pub ip: PathBuf,
    pub mkfs_erofs: PathBuf,
    pub mkfs_ext4: PathBuf,
    pub qemu_img: PathBuf,
    pub genisoimage: PathBuf,
    pub tailscale: PathBuf,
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
            Ok(s) => toml::from_str(&s).map_err(|e| {
                let hint = if e.message().contains("unknown field `pasta`") {
                    "\nownlab no longer uses pasta (it has a built-in egress relay); delete the \
                     `pasta` line"
                } else {
                    ""
                };
                anyhow::anyhow!("parsing {}: {e}{hint}", config_file.display())
            })?,
            // Only the default location is optional.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit_config => {
                Settings::default()
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", config_file.display())),
        };
        let t = &settings.tools;
        let tools = Tools {
            cloud_hypervisor: tool(t.cloud_hypervisor.as_ref(), &["cloud-hypervisor"]),
            nft: tool(t.nft.as_ref(), &["nft"]),
            ip: tool(t.ip.as_ref(), &["ip"]),
            mkfs_erofs: tool(t.mkfs_erofs.as_ref(), &["mkfs.erofs"]),
            mkfs_ext4: tool(t.mkfs_ext4.as_ref(), &["mkfs.ext4"]),
            qemu_img: tool(t.qemu_img.as_ref(), &["qemu-img"]),
            genisoimage: tool(
                t.genisoimage.as_ref(),
                &["genisoimage", "mkisofs", "xorrisofs"],
            ),
            tailscale: tool(t.tailscale.as_ref(), &["tailscale"]),
            tailscaled: tool(t.tailscaled.as_ref(), &["tailscaled"]),
        };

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
        if s.kernel.is_none() {
            tracing::warn!(
                "no guest kernel configured: containers can't start until `kernel` is set in {}",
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
            ("nft", &t.nft),
            ("ip", &t.ip),
            ("mkfs.erofs", &t.mkfs_erofs),
            ("mkfs.ext4", &t.mkfs_ext4),
        ];
        if self.settings.tailscale.enabled {
            required.push(("tailscale", &t.tailscale));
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
    pub fn vm_disk(&self, project: &str, workload: &str, slot: u32) -> PathBuf {
        self.data_dir
            .join("vms")
            .join(project)
            .join(workload)
            .join(format!("{slot}.qcow2"))
    }
    pub fn vm_dir(&self, project: &str, workload: &str) -> PathBuf {
        self.data_dir.join("vms").join(project).join(workload)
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
    pub fn s3_port(&self) -> u16 {
        self.settings.s3_port.unwrap_or(9000)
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
