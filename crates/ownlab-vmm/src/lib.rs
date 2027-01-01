//! cloud-hypervisor driver.
//!
//! One `cloud-hypervisor` process per instance. The process is started with
//! only its VMM-level options (the REST API socket and the event monitor);
//! the VM itself is described by a [`VmSpec`], sent as JSON to `vm.create`
//! and booted with `vm.boot`. After that the process is controlled through
//! the same API ([`Api`]) and talks to the guest over hybrid vsock
//! ([`vsock_connect`]): a unix socket where the host writes
//! `CONNECT <port>\n` and the VMM answers `OK <port>\n`.
//!
//! Each process is confined to its own VM's files ([`sandbox`]). It gets the
//! VM's TAPs as open file descriptors, and needs no privileges beyond
//! `/dev/kvm`.

mod connect;
pub mod sandbox;
pub mod saved;

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use http::Method;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};

pub use connect::connect;
use sandbox::{Access, Files};

/// How the guest is booted.
#[derive(Debug, Clone)]
pub enum Boot {
    /// Direct kernel boot (containers).
    Kernel {
        kernel: PathBuf,
        initramfs: PathBuf,
        cmdline: String,
    },
    /// UEFI firmware booting a disk image (full VMs).
    Firmware(PathBuf),
}

#[derive(Debug, Clone)]
pub struct DiskSpec {
    pub path: PathBuf,
    pub readonly: bool,
    pub serial: Option<String>,
    /// `raw` or `qcow2`.
    pub image_type: String,
    /// Bypass the host page cache (`O_DIRECT`), so a guest's writes aren't
    /// cached twice. Only for raw disks [`direct_io_supported`] accepts:
    /// read-only images are better off in the shared page cache.
    pub direct: bool,
}

#[derive(Debug, Clone)]
pub struct NetSpec {
    /// Its name. The VMM gets the TAP itself opened ([`start`]).
    pub tap: String,
    pub mac: String,
}

/// I/O limits, enforced by cloud-hypervisor's token-bucket rate limiters.
/// Every rate is per second.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoLimits {
    /// Bytes per second across all disks together.
    pub disk_bandwidth: Option<u64>,
    /// I/O operations per second across all disks together.
    pub disk_iops: Option<u64>,
    /// Bytes per second per network interface, in each direction.
    pub net_bandwidth: Option<u64>,
}

/// Room for growing a running VM with [`Api::resize`]. The guest is booted
/// with `max_cpus` possible vCPUs and a virtio-mem region that can grow its
/// memory to `max_memory_mib`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hotplug {
    pub max_cpus: u32,
    pub max_memory_mib: u64,
}

/// virtio-mem plugs memory in blocks; keep the hotplug region aligned.
const HOTPLUG_ALIGN_MIB: u64 = 128;

/// Most queues a disk, or queue pairs a network interface, gets. Each queue
/// is a thread in the VMM; past a handful they stop paying for themselves.
const MAX_QUEUES: u32 = 8;

/// Queues per disk, and queue pairs per network interface, for a guest
/// booted with `cpus` vCPUs: one per vCPU, so that each can submit I/O
/// without sharing a queue. Fixed at boot; vCPUs hotplugged later share.
///
/// A TAP for more than one pair must be created multiqueue
/// (`IFF_MULTI_QUEUE`), and opened that way, once for each pair.
pub fn queue_pairs(cpus: u32) -> u16 {
    u16::try_from(cpus.clamp(1, MAX_QUEUES)).expect("at most MAX_QUEUES")
}

/// Can `path` be read with `O_DIRECT` at 512-byte alignment? That is what
/// [`DiskSpec::direct`] needs without changing the guest's view of the
/// disk: cloud-hypervisor gives the guest a logical block size of the
/// host's direct I/O alignment, and a larger one than 512 bytes would
/// break filesystems made with smaller blocks (mkfs.ext4 picks 1 KiB ones
/// for small volumes). Also false where the filesystem can't do direct I/O
/// at all.
pub fn direct_io_supported(path: &Path) -> bool {
    use rustix::fs::{Mode, OFlags};

    const SECTOR: usize = 512;
    let Ok(fd) = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECT | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    // Direct I/O needs an aligned buffer too.
    let mut buf = vec![0u8; 2 * SECTOR];
    let start = buf.as_ptr().align_offset(SECTOR);
    rustix::io::pread(&fd, &mut buf[start..start + SECTOR], 0).is_ok()
}

/// Where a character device goes.
#[derive(Debug, Clone)]
pub enum Output {
    Off,
    File(PathBuf),
    Socket(PathBuf),
}

/// Everything needed to start a VM.
#[derive(Debug, Clone)]
pub struct VmSpec {
    pub cpus: u32,
    pub memory_mib: u64,
    pub boot: Boot,
    pub disks: Vec<DiskSpec>,
    pub nets: Vec<NetSpec>,
    /// Hybrid vsock: (guest CID, host unix socket path).
    pub vsock: Option<(u32, PathBuf)>,
    pub serial: Output,
    pub console: Output,
    pub api_socket: PathBuf,
    /// DMI serial number (cloud-init can read it).
    pub platform_serial: Option<String>,
    /// Lifecycle events (boot, reboot, guest panic, ...) as a stream of
    /// JSON objects, read with [`EventReader`].
    pub event_monitor: Option<PathBuf>,
    /// Files the VMM may read that aren't named in the spec, such as the
    /// backing files of qcow2 disks. The VMM is always confined with
    /// Landlock to the files in the spec plus these (see
    /// [`landlock_supported`]).
    pub extra_read_paths: Vec<PathBuf>,
    /// A directory the VMM may write to, for snapshots. It must exist.
    pub snapshot_dir: Option<PathBuf>,
    /// A virtio-watchdog device: a guest whose watchdog daemon stops
    /// petting it is reset.
    pub watchdog: bool,
    pub limits: IoLimits,
    pub hotplug: Option<Hotplug>,
}

/// Is Landlock enabled in the running kernel? cloud-hypervisor refuses to
/// create a VM with Landlock otherwise.
pub fn landlock_supported() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .is_ok_and(|lsms| lsms.trim().split(',').any(|l| l == "landlock"))
}

/// A path as a cloud-hypervisor command-line option value. Options are
/// comma-separated `key=value` lists, so a comma in a path would be read as
/// another option. Only the VMM-level options are passed this way; the VM
/// config goes over the API as JSON, where any path is fine.
fn path_value(p: &Path) -> Result<String> {
    let s = p
        .to_str()
        .with_context(|| format!("{} is not valid UTF-8", p.display()))?;
    if s.contains(',') {
        bail!("cloud-hypervisor can't use paths containing a comma: {s}");
    }
    Ok(s.to_owned())
}

// ---------------------------------------------------------------------------
// The `vm.create` request body.
//
// A subset of cloud-hypervisor's `VmConfig` (see the OpenAPI spec in its
// `vmm/src/api/openapi/cloud-hypervisor.yaml`). Fields left out take
// cloud-hypervisor's defaults; `serial` and `console` are always set,
// because their defaults write to the VMM's terminal.
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct VmConfig<'a> {
    cpus: CpusConfig,
    memory: MemoryConfig,
    payload: PayloadConfig<'a>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rate_limit_groups: Vec<RateLimitGroupConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    disks: Vec<DiskConfig<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    net: Vec<NetConfig<'a>>,
    rng: RngConfig,
    balloon: BalloonConfig,
    serial: ConsoleConfig<'a>,
    console: ConsoleConfig<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vsock: Option<VsockConfig<'a>>,
    pvpanic: bool,
    watchdog: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<PlatformConfig<'a>>,
    landlock_enable: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    landlock_rules: Vec<LandlockConfig<'a>>,
}

#[derive(Debug, Serialize)]
struct CpusConfig {
    boot_vcpus: u32,
    max_vcpus: u32,
}

#[derive(Debug, Serialize)]
struct MemoryConfig {
    /// Bytes.
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    hotplug_method: Option<&'static str>,
    /// Bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    hotplug_size: Option<u64>,
}

#[derive(Debug, Default, Serialize)]
struct PayloadConfig<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    firmware: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kernel: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    initramfs: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cmdline: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct TokenBucket {
    size: u64,
    /// Milliseconds.
    refill_time: u64,
}

impl TokenBucket {
    /// Refills `rate` units every second.
    fn per_second(rate: u64) -> Self {
        Self {
            size: rate,
            refill_time: 1000,
        }
    }
}

#[derive(Debug, Serialize)]
struct RateLimiterConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    bandwidth: Option<TokenBucket>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ops: Option<TokenBucket>,
}

#[derive(Debug, Serialize)]
struct RateLimitGroupConfig {
    id: &'static str,
    rate_limiter_config: RateLimiterConfig,
}

#[derive(Debug, Serialize)]
struct DiskConfig<'a> {
    path: &'a Path,
    image_type: &'static str,
    readonly: bool,
    backing_files: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    serial: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate_limit_group: Option<&'static str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    direct: bool,
    num_queues: u16,
}

#[derive(Debug, Serialize)]
struct NetConfig<'a> {
    tap: &'a str,
    mac: &'a str,
    /// Receive and transmit queues together: twice the pairs.
    num_queues: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate_limiter_config: Option<RateLimiterConfig>,
}

#[derive(Debug, Serialize)]
struct RngConfig {
    src: &'static str,
}

#[derive(Debug, Serialize)]
struct BalloonConfig {
    size: u64,
    free_page_reporting: bool,
}

#[derive(Debug, Serialize)]
#[serde(tag = "mode")]
enum ConsoleConfig<'a> {
    Off,
    File { file: &'a Path },
    Socket { socket: &'a Path },
}

impl<'a> From<&'a Output> for ConsoleConfig<'a> {
    fn from(o: &'a Output) -> Self {
        match o {
            Output::Off => Self::Off,
            Output::File(file) => Self::File { file },
            Output::Socket(socket) => Self::Socket { socket },
        }
    }
}

#[derive(Debug, Serialize)]
struct VsockConfig<'a> {
    cid: u32,
    socket: &'a Path,
}

#[derive(Debug, Serialize)]
struct PlatformConfig<'a> {
    system_serial_number: &'a str,
}

#[derive(Debug, Serialize)]
struct LandlockConfig<'a> {
    path: &'a Path,
    access: &'static str,
}

/// cloud-hypervisor's name for a disk image format.
fn image_type(format: &str) -> Result<&'static str> {
    Ok(match format {
        "raw" => "Raw",
        "qcow2" => "Qcow2",
        other => bail!("unsupported disk image type `{other}`"),
    })
}

impl VmSpec {
    /// The `vm.create` request body.
    fn config(&self) -> Result<VmConfig<'_>> {
        let cpus = CpusConfig {
            boot_vcpus: self.cpus,
            max_vcpus: self
                .hotplug
                .map_or(self.cpus, |h| h.max_cpus.max(self.cpus)),
        };
        let room = self.hotplug.map_or(0, |h| {
            let room = h.max_memory_mib.saturating_sub(self.memory_mib);
            room - room % HOTPLUG_ALIGN_MIB
        });
        let memory = MemoryConfig {
            size: self.memory_mib << 20,
            hotplug_method: (room > 0).then_some("VirtioMem"),
            hotplug_size: (room > 0).then_some(room << 20),
        };
        let payload = match &self.boot {
            Boot::Kernel {
                kernel,
                initramfs,
                cmdline,
            } => PayloadConfig {
                kernel: Some(kernel),
                initramfs: Some(initramfs),
                cmdline: Some(cmdline),
                ..PayloadConfig::default()
            },
            Boot::Firmware(fw) => PayloadConfig {
                firmware: Some(fw),
                ..PayloadConfig::default()
            },
        };

        let disk_limit = RateLimiterConfig {
            bandwidth: self.limits.disk_bandwidth.map(TokenBucket::per_second),
            ops: self.limits.disk_iops.map(TokenBucket::per_second),
        };
        let disk_group = ((disk_limit.bandwidth.is_some() || disk_limit.ops.is_some())
            && !self.disks.is_empty())
        .then_some("disks");
        let rate_limit_groups = disk_group
            .map(|id| RateLimitGroupConfig {
                id,
                rate_limiter_config: disk_limit,
            })
            .into_iter()
            .collect();
        let queues = queue_pairs(self.cpus);
        let disks = self
            .disks
            .iter()
            .map(|d| {
                let image_type = image_type(&d.image_type)?;
                Ok(DiskConfig {
                    path: &d.path,
                    image_type,
                    readonly: d.readonly,
                    backing_files: image_type == "Qcow2",
                    serial: d.serial.as_deref(),
                    rate_limit_group: disk_group,
                    direct: d.direct && image_type == "Raw",
                    num_queues: queues,
                })
            })
            .collect::<Result<_>>()?;
        let net = self
            .nets
            .iter()
            .map(|n| NetConfig {
                tap: &n.tap,
                mac: &n.mac,
                num_queues: 2 * queues,
                rate_limiter_config: self.limits.net_bandwidth.map(|rate| RateLimiterConfig {
                    bandwidth: Some(TokenBucket::per_second(rate)),
                    ops: None,
                }),
            })
            .collect();

        Ok(VmConfig {
            cpus,
            memory,
            payload,
            rate_limit_groups,
            disks,
            net,
            rng: RngConfig {
                src: "/dev/urandom",
            },
            // Guests return freed memory to the host.
            balloon: BalloonConfig {
                size: 0,
                free_page_reporting: true,
            },
            serial: (&self.serial).into(),
            console: (&self.console).into(),
            vsock: self
                .vsock
                .as_ref()
                .map(|(cid, socket)| VsockConfig { cid: *cid, socket }),
            // Guest kernel panics are reported as events.
            pvpanic: true,
            watchdog: self.watchdog,
            platform: self
                .platform_serial
                .as_deref()
                .map(|system_serial_number| PlatformConfig {
                    system_serial_number,
                }),
            landlock_enable: true,
            landlock_rules: self
                .extra_read_paths
                .iter()
                .map(|path| LandlockConfig { path, access: "r" })
                .chain(
                    self.snapshot_dir
                        .iter()
                        .map(|path| LandlockConfig { path, access: "rw" }),
                )
                .collect(),
        })
    }

    /// The directory of the VMM's sockets, which it makes itself.
    fn dir(&self) -> Result<&Path> {
        let dir = self.api_socket.parent();
        dir.context("the API socket is in no directory")
    }

    /// The files it gets.
    fn files(&self) -> Files {
        let mut files = Files::default();
        let mut add = |path: &Path, access| files.add(path, access);
        let sockets = [
            Some(&self.api_socket),
            self.event_monitor.as_ref(),
            self.vsock.as_ref().map(|(_, socket)| socket),
        ];
        let outputs = [&self.serial, &self.console].map(|o| match o {
            Output::Off => None,
            Output::File(path) | Output::Socket(path) => Some(path),
        });
        for path in sockets.into_iter().chain(outputs).flatten() {
            add(path.parent().unwrap_or(path), Access::Write);
        }
        match &self.boot {
            Boot::Kernel {
                kernel, initramfs, ..
            } => {
                add(kernel, Access::Read);
                add(initramfs, Access::Read);
            }
            Boot::Firmware(path) => add(path, Access::Read),
        }
        for disk in &self.disks {
            let access = if disk.readonly {
                Access::Read
            } else {
                Access::Write
            };
            add(&disk.path, access);
        }
        for path in &self.extra_read_paths {
            add(path, Access::Read);
        }
        if let Some(dir) = &self.snapshot_dir {
            add(dir, Access::Write);
        }
        files
    }

    /// Command-line arguments for `cloud-hypervisor`: only the VMM-level
    /// options that the API doesn't cover.
    fn vmm_args(&self) -> Result<Vec<String>> {
        let mut a = vec![
            "--api-socket".into(),
            format!("path={}", path_value(&self.api_socket)?),
        ];
        if let Some(path) = &self.event_monitor {
            a.extend([
                "--event-monitor".into(),
                format!("path={}", path_value(path)?),
            ]);
        }
        Ok(a)
    }
}

/// Have the kernel send the child `signal` when the daemon dies, however it
/// dies: a VMM outliving its daemon would keep its guest (and the guest's
/// volumes) running next to the instance that replaces it.
///
/// The signal fires when the spawning *thread* exits; VMMs are spawned
/// from the async runtime's worker threads, which live as long as the
/// daemon.
#[allow(unsafe_code)] // `pre_exec` is unsafe; the closure only makes syscalls.
pub fn die_with_parent(cmd: &mut Command, signal: rustix::process::Signal) {
    let parent = rustix::process::getpid();
    // SAFETY: prctl and getppid are async-signal-safe raw syscalls.
    unsafe {
        cmd.pre_exec(move || {
            rustix::process::set_parent_process_death_signal(Some(signal))?;
            // The parent may have died before the signal was armed.
            if rustix::process::getppid() != Some(parent) {
                return Err(std::io::Error::other("parent exited"));
            }
            Ok(())
        });
    }
}

/// Kill cloud-hypervisor processes whose API socket is under `instances`:
/// VMMs a previous daemon left running. Returns how many there were.
pub fn kill_leftover_vmms(instances: &Path) -> usize {
    let needle = format!("path={}/", instances.display());
    let mut pids = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
        let is_vmm = args
            .windows(2)
            .any(|w| w[0] == b"--api-socket" && w[1].starts_with(needle.as_bytes()));
        if is_vmm && let Some(pid) = rustix::process::Pid::from_raw(pid) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
            pids.push(pid);
        }
    }
    // Wait (briefly) until they're gone, so their files and devices are free.
    for _ in 0..50 {
        if pids
            .iter()
            .all(|p| !Path::new(&format!("/proc/{}", p.as_raw_nonzero())).exists())
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    pids.len()
}

/// How long cloud-hypervisor gets to open its API socket.
const API_READY_TIMEOUT: Duration = Duration::from_secs(10);

/// Start cloud-hypervisor, then create and boot the VM through its API.
/// `taps` has the TAP of each of the spec's networks, opened once for each
/// queue pair. Its own diagnostics go to `log_file`. If any step fails, the
/// process is killed and the error returned.
pub async fn start(
    binary: &Path,
    spec: &VmSpec,
    taps: Vec<Vec<OwnedFd>>,
    log_file: &Path,
) -> Result<Child> {
    // Build the config first: a bad spec fails before anything is started.
    let mut config = spec.config()?;
    // Networks are added one by one, each with its TAP.
    let nets = std::mem::take(&mut config.net);
    if nets.len() != taps.len() {
        bail!("{} TAPs for {} networks", taps.len(), nets.len());
    }
    let nets: Vec<_> = nets
        .iter()
        .map(|n| {
            let mut net = serde_json::to_value(n)?;
            // By name it would look for it in its own namespace.
            if let Some(net) = net.as_object_mut() {
                net.remove("tap");
            }
            serde_json::to_vec(&net)
        })
        .collect::<Result<_, _>>()
        .context("encoding the VM's networks")?;
    let config = serde_json::to_vec(&config).context("encoding the VM config")?;
    launch(binary, spec, spec.files(), log_file, async |api| {
        api.put_json("vm.create", config).await?;
        for (net, tap) in nets.into_iter().zip(taps) {
            api.put_with("vm.add-net", net, tap).await?;
        }
        api.put("vm.boot").await
    })
    .await
}

/// Like [`start`], but bring back the VM saved in `dir`
/// ([`saved::prepare`], which says what TAPs it has), paused:
/// [`Api::resume`] lets it run.
pub async fn restore(
    binary: &Path,
    spec: &VmSpec,
    dir: &Path,
    nets: &[saved::SavedNet],
    taps: Vec<Vec<OwnedFd>>,
    log_file: &Path,
) -> Result<Child> {
    let counts: Vec<_> = taps.iter().map(Vec::len).collect();
    if !nets.iter().map(|n| usize::from(n.queue_pairs)).eq(counts) {
        bail!("the TAPs aren't those of the saved VM");
    }
    let body = serde_json::json!({
        "source_url": file_url(dir)?,
        // Which network each of the descriptors is for, in their order.
        "net_fds": nets
            .iter()
            .map(|n| serde_json::json!({ "id": n.id, "num_fds": n.queue_pairs }))
            .collect::<Vec<_>>(),
    });
    let body = serde_json::to_vec(&body)?;
    let mut files = spec.files();
    files.add(dir, Access::Read);
    for path in saved::linked(dir)? {
        files.add(&path, Access::Read);
    }
    launch(binary, spec, files, log_file, async |api| {
        api.put_with("vm.restore", body, taps.into_iter().flatten().collect())
            .await
    })
    .await
}

fn file_url(dir: &Path) -> Result<String> {
    let dir = dir.to_str().context("the path isn't UTF-8")?;
    Ok(format!("file://{dir}"))
}

async fn launch(
    binary: &Path,
    spec: &VmSpec,
    files: Files,
    log_file: &Path,
    begin: impl AsyncFnOnce(&Api) -> Result<()>,
) -> Result<Child> {
    let log = std::fs::File::create(log_file)
        .with_context(|| format!("creating {}", log_file.display()))?;
    // Its path, whichever links lead there: it has none of them.
    let program =
        std::fs::canonicalize(binary).with_context(|| format!("finding {}", binary.display()))?;
    let mut cmd = Command::new(&program);
    cmd.args(spec.vmm_args()?)
        // The daemon's may hold secrets.
        .env_clear()
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .kill_on_drop(false);
    let mut child = sandbox::spawn(cmd, &program, spec.dir()?, &files)
        .await
        .with_context(|| format!("starting {}", binary.display()))?;

    let api = Api::new(&spec.api_socket);
    let boot = async {
        api.wait_ready(API_READY_TIMEOUT).await?;
        begin(&api).await
    };
    let booted = tokio::select! {
        r = boot => r,
        // Don't wait out the timeout for a VMM that has already died.
        s = child.wait() => match s {
            Ok(s) => Err(anyhow::anyhow!("cloud-hypervisor exited during startup ({s})")),
            Err(e) => Err(anyhow::Error::new(e).context("waiting for cloud-hypervisor")),
        },
    };
    if let Err(e) = booted {
        let _ = child.kill().await;
        return Err(e);
    }
    Ok(child)
}

/// The cloud-hypervisor REST API of one VM.
#[derive(Debug, Clone)]
pub struct Api {
    socket: PathBuf,
}

impl Api {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    async fn request(
        &self,
        method: Method,
        endpoint: &str,
        body: Option<Vec<u8>>,
        fds: Vec<OwnedFd>,
    ) -> Result<Vec<u8>> {
        let path = format!("/api/v1/{endpoint}");
        let (status, resp) = connect::request(&self.socket, method, &path, body, fds).await?;
        if !status.is_success() {
            bail!(
                "{endpoint}: {status} {}",
                String::from_utf8_lossy(&resp).trim()
            );
        }
        Ok(resp)
    }

    async fn get(&self, endpoint: &str) -> Result<Vec<u8>> {
        self.request(Method::GET, endpoint, None, Vec::new()).await
    }

    async fn put(&self, endpoint: &str) -> Result<()> {
        self.request(Method::PUT, endpoint, None, Vec::new())
            .await
            .map(drop)
    }

    async fn put_json(&self, endpoint: &str, body: Vec<u8>) -> Result<()> {
        self.put_with(endpoint, body, Vec::new()).await
    }

    /// Hand over file descriptors, too.
    async fn put_with(&self, endpoint: &str, body: Vec<u8>, fds: Vec<OwnedFd>) -> Result<()> {
        self.request(Method::PUT, endpoint, Some(body), fds)
            .await
            .map(drop)
    }

    /// Wait until the API socket accepts connections.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.get("vmm.ping").await.is_ok() {
                return Ok(());
            }
            if tokio::time::Instant::now() > deadline {
                bail!("cloud-hypervisor API did not come up");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Device I/O counters (`vm.counters`): per device, e.g.
    /// `{"_disk0": {"read_bytes": ..}, "_net3": {"rx_bytes": ..}}`.
    pub async fn counters(&self) -> Result<serde_json::Value> {
        let body = self.get("vm.counters").await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Change the number of vCPUs and the memory of a running VM, within
    /// the [`Hotplug`] room it was booted with.
    pub async fn resize(&self, cpus: u32, memory_mib: u64) -> Result<()> {
        let body = serde_json::json!({
            "desired_vcpus": cpus,
            "desired_ram": memory_mib << 20,
        });
        self.put_json("vm.resize", serde_json::to_vec(&body)?).await
    }

    /// Resize the raw disk with this serial, and the file it is, to `size`
    /// bytes, a multiple of 512. The guest is told, but has to grow what is
    /// on the disk itself. A smaller size cuts off the file's end: the caller
    /// must see to it that this only grows it.
    pub async fn resize_disk(&self, serial: &str, size: u64) -> Result<()> {
        let info = self.info().await?;
        let id = disk_id(&info, serial).with_context(|| format!("no disk {serial}"))?;
        let body = serde_json::json!({ "id": id, "desired_size": size });
        self.put_json("vm.resize-disk", serde_json::to_vec(&body)?)
            .await
    }

    async fn info(&self) -> Result<serde_json::Value> {
        let body = self.get("vm.info").await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// The memory the VM has, in bytes.
    pub async fn memory(&self) -> Result<u64> {
        let info = self.info().await?;
        info["memory_actual_size"]
            .as_u64()
            .context("vm.info has no memory size")
    }

    /// Stop the vCPUs, once the disks have nothing in flight.
    pub async fn pause(&self) -> Result<()> {
        self.put("vm.pause").await
    }

    pub async fn resume(&self) -> Result<()> {
        self.put("vm.resume").await
    }

    /// Save a paused VM's memory and devices (not its disks) to `dir`,
    /// which must be its [`VmSpec::snapshot_dir`].
    pub async fn snapshot(&self, dir: &Path) -> Result<()> {
        let body = serde_json::json!({ "destination_url": file_url(dir)? });
        self.put_json("vm.snapshot", serde_json::to_vec(&body)?)
            .await
    }

    /// ACPI/GPIO power button: a full OS shuts down cleanly.
    pub async fn power_button(&self) -> Result<()> {
        self.put("vm.power-button").await
    }

    /// Stop the VMM process.
    pub async fn shutdown_vmm(&self) -> Result<()> {
        self.put("vmm.shutdown").await
    }
}

/// The id cloud-hypervisor gave the disk with this serial.
fn disk_id<'a>(info: &'a serde_json::Value, serial: &str) -> Option<&'a str> {
    info["config"]["disks"]
        .as_array()?
        .iter()
        .find(|d| d["serial"] == serial)?["id"]
        .as_str()
}

/// One event from cloud-hypervisor's event monitor, e.g. source `vm`,
/// event `rebooting`, or event `panic` from the pvpanic device.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct VmmEvent {
    pub source: String,
    pub event: String,
}

/// Follows the event monitor file of a running VMM.
///
/// cloud-hypervisor writes one pretty-printed JSON object per event to the
/// file; the reader polls it and yields each complete object once.
#[derive(Debug)]
pub struct EventReader {
    path: PathBuf,
    offset: u64,
    pending: Vec<u8>,
    ready: std::collections::VecDeque<VmmEvent>,
}

/// The most of the events read at once.
const MAX_EVENTS: u64 = 1 << 20;

/// The start of an event monitor file, as text.
pub async fn read_events(path: &Path) -> String {
    use tokio::io::AsyncReadExt as _;
    let mut text = Vec::new();
    if let Ok(f) = connect::open_output(path) {
        let _ = f.take(MAX_EVENTS).read_to_end(&mut text).await;
    }
    String::from_utf8_lossy(&text).into_owned()
}

impl EventReader {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            offset: 0,
            pending: Vec::new(),
            ready: std::collections::VecDeque::new(),
        }
    }

    /// The next event, waiting for one to be written.
    pub async fn next(&mut self) -> VmmEvent {
        loop {
            if let Some(e) = self.ready.pop_front() {
                return e;
            }
            if !self.poll().await {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }

    /// Read new bytes; returns whether there were any.
    async fn poll(&mut self) -> bool {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let Ok(mut f) = connect::open_output(&self.path) else {
            return false;
        };
        if f.seek(std::io::SeekFrom::Start(self.offset)).await.is_err() {
            return false;
        }
        let mut buf = Vec::new();
        let mut f = f.take(MAX_EVENTS);
        if f.read_to_end(&mut buf).await.is_err() || buf.is_empty() {
            return false;
        }
        self.offset += buf.len() as u64;
        self.feed(&buf);
        true
    }

    /// Parse complete objects from `bytes` (and earlier leftovers); keep a
    /// trailing partial object for the next read.
    fn feed(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
        let mut stream =
            serde_json::Deserializer::from_slice(&self.pending).into_iter::<serde_json::Value>();
        let mut consumed = 0;
        loop {
            match stream.next() {
                Some(Ok(v)) => {
                    consumed = stream.byte_offset();
                    if let Ok(e) = serde_json::from_value::<VmmEvent>(v) {
                        self.ready.push_back(e);
                    }
                }
                // Incomplete object: wait for the rest.
                Some(Err(e)) if e.is_eof() => break,
                // Everything parsed, or garbage: drop what was read so far.
                Some(Err(_)) | None => {
                    consumed = self.pending.len();
                    break;
                }
            }
        }
        self.pending.drain(..consumed);
    }
}

/// How long the guest gets to accept a vsock connection.
const VSOCK_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Connect to a guest vsock port through cloud-hypervisor's hybrid vsock
/// socket.
pub async fn vsock_connect(socket: &Path, port: u32) -> Result<UnixStream> {
    let mut stream = connect(socket)
        .await
        .with_context(|| format!("connecting to {}", socket.display()))?;
    stream
        .write_all(format!("CONNECT {port}\n").as_bytes())
        .await?;
    // Read the "OK <port>\n" reply byte by byte so no payload is consumed.
    // A guest that never set up vsock (still booting, or hung) leaves the
    // request unanswered rather than refusing it.
    let mut reader = BufReader::with_capacity(1, &mut stream);
    let mut line = String::new();
    tokio::time::timeout(VSOCK_CONNECT_TIMEOUT, reader.read_line(&mut line))
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "the guest did not answer on vsock port {port} within {}s (is it still \
                 booting, or hung?)",
                VSOCK_CONNECT_TIMEOUT.as_secs()
            )
        })??;
    if line.trim().is_empty() {
        bail!("nothing in the guest is listening on vsock port {port} (yet)");
    }
    if !line.starts_with("OK ") {
        bail!("vsock connect to port {port} failed: {}", line.trim());
    }
    Ok(stream)
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`).
#[cfg(kani)]
mod verified {
    use super::*;

    /// Of every number of vCPUs, there is a queue, and not too many.
    #[kani::proof]
    fn queues_are_bounded() {
        let cpus: u32 = kani::any();
        let pairs = u32::from(queue_pairs(cpus));
        assert!(pairs >= 1 && pairs <= MAX_QUEUES && pairs <= cpus.max(1));
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn finds_disks_by_serial() {
        let info = json!({"config": {"disks": [
            {"id": "_disk0", "serial": "ownlab-root"},
            {"id": "_disk1", "serial": null},
            {"id": "_disk2", "serial": "ownlab-vol-0"},
        ]}});
        assert_eq!(disk_id(&info, "ownlab-vol-0"), Some("_disk2"));
        assert_eq!(disk_id(&info, "ownlab-vol-1"), None);
        assert_eq!(disk_id(&json!({"config": {}}), "ownlab-vol-0"), None);
    }

    fn spec() -> VmSpec {
        VmSpec {
            cpus: 2,
            memory_mib: 512,
            boot: Boot::Firmware("/fw/CLOUDHV.fd".into()),
            disks: vec![
                DiskSpec {
                    path: "/vms/disk.qcow2".into(),
                    readonly: false,
                    serial: Some("d0".into()),
                    image_type: "qcow2".into(),
                    direct: false,
                },
                DiskSpec {
                    path: "/vols/v.raw".into(),
                    readonly: true,
                    serial: None,
                    image_type: "raw".into(),
                    direct: false,
                },
            ],
            nets: vec![NetSpec {
                tap: "olt0".into(),
                mac: "52:54:00:00:00:01".into(),
            }],
            vsock: None,
            serial: Output::Socket("/run/serial.sock".into()),
            console: Output::Off,
            api_socket: "/run/api.sock".into(),
            platform_serial: Some("ownlab:p/vm".into()),
            event_monitor: Some("/run/events.json".into()),
            extra_read_paths: vec!["/images/base.img".into()],
            snapshot_dir: Some("/snapshots/vm".into()),
            watchdog: true,
            limits: IoLimits {
                disk_bandwidth: Some(50 << 20),
                disk_iops: Some(1000),
                net_bandwidth: Some(10 << 20),
            },
            hotplug: Some(Hotplug {
                max_cpus: 8,
                max_memory_mib: 4096 + 100,
            }),
        }
    }

    fn config(s: &VmSpec) -> Value {
        serde_json::to_value(s.config().unwrap()).unwrap()
    }

    #[test]
    fn renders_limits_hotplug_and_sandbox() {
        let c = config(&spec());
        assert_eq!(c["cpus"], json!({"boot_vcpus": 2, "max_vcpus": 8}));
        // 4196 - 512 = 3684 MiB of room, aligned down to 128 MiB.
        assert_eq!(
            c["memory"],
            json!({"size": 512u64 << 20, "hotplug_method": "VirtioMem", "hotplug_size": 3584u64 << 20})
        );
        assert_eq!(c["payload"], json!({"firmware": "/fw/CLOUDHV.fd"}));
        assert_eq!(
            c["rate_limit_groups"],
            json!([{"id": "disks", "rate_limiter_config": {
                "bandwidth": {"size": 50u64 << 20, "refill_time": 1000},
                "ops": {"size": 1000, "refill_time": 1000},
            }}])
        );
        assert_eq!(
            c["disks"],
            json!([
                {"path": "/vms/disk.qcow2", "image_type": "Qcow2", "readonly": false,
                 "backing_files": true, "serial": "d0", "rate_limit_group": "disks",
                 "num_queues": 2},
                {"path": "/vols/v.raw", "image_type": "Raw", "readonly": true,
                 "backing_files": false, "rate_limit_group": "disks", "num_queues": 2},
            ])
        );
        assert_eq!(
            c["net"],
            json!([{"tap": "olt0", "mac": "52:54:00:00:00:01", "num_queues": 4,
                    "rate_limiter_config": {
                "bandwidth": {"size": 10u64 << 20, "refill_time": 1000},
            }}])
        );
        assert_eq!(
            c["serial"],
            json!({"mode": "Socket", "socket": "/run/serial.sock"})
        );
        assert_eq!(c["console"], json!({"mode": "Off"}));
        assert_eq!(
            c["platform"],
            json!({"system_serial_number": "ownlab:p/vm"})
        );
        assert_eq!(c["landlock_enable"], json!(true));
        assert_eq!(
            c["landlock_rules"],
            json!([
                {"path": "/images/base.img", "access": "r"},
                {"path": "/snapshots/vm", "access": "rw"},
            ])
        );
        assert_eq!(c["watchdog"], json!(true));
        assert_eq!(c["pvpanic"], json!(true));
        assert_eq!(
            c["balloon"],
            json!({"size": 0, "free_page_reporting": true})
        );
    }

    #[test]
    fn plain_spec_has_no_optional_fields() {
        let s = VmSpec {
            watchdog: false,
            limits: IoLimits::default(),
            hotplug: None,
            platform_serial: None,
            extra_read_paths: Vec::new(),
            snapshot_dir: None,
            ..spec()
        };
        let c = config(&s);
        assert_eq!(c["cpus"], json!({"boot_vcpus": 2, "max_vcpus": 2}));
        assert_eq!(c["memory"], json!({"size": 512u64 << 20}));
        for field in ["rate_limit_groups", "landlock_rules", "platform", "vsock"] {
            assert!(c.get(field).is_none(), "{field}");
        }
        // Landlock is never optional.
        assert_eq!(c["landlock_enable"], json!(true));
        assert!(
            c["disks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d.get("rate_limit_group").is_none())
        );
        assert!(c["net"][0].get("rate_limiter_config").is_none());
    }

    #[test]
    fn kernel_boot_and_vsock() {
        let s = VmSpec {
            boot: Boot::Kernel {
                kernel: "/k/vmlinux".into(),
                initramfs: "/k/initrd".into(),
                cmdline: "console=ttyS0 quiet".into(),
            },
            vsock: Some((42, "/run/vsock.sock".into())),
            serial: Output::File("/log/serial.log".into()),
            ..spec()
        };
        let c = config(&s);
        assert_eq!(
            c["payload"],
            json!({"kernel": "/k/vmlinux", "initramfs": "/k/initrd", "cmdline": "console=ttyS0 quiet"})
        );
        assert_eq!(c["vsock"], json!({"cid": 42, "socket": "/run/vsock.sock"}));
        assert_eq!(
            c["serial"],
            json!({"mode": "File", "file": "/log/serial.log"})
        );
    }

    #[test]
    fn vm_paths_may_contain_commas() {
        // VM paths travel as JSON strings now; only VMM-level options are
        // comma-separated command-line values.
        let mut s = spec();
        s.disks[0].path = "/vms/a,backing_files=on".into();
        assert_eq!(
            config(&s)["disks"][0]["path"],
            json!("/vms/a,backing_files=on")
        );
        let mut s = spec();
        s.api_socket = "/run/a,b.sock".into();
        assert!(s.vmm_args().is_err());
    }

    #[test]
    fn vmm_args_are_only_api_socket_and_event_monitor() {
        assert_eq!(
            spec().vmm_args().unwrap(),
            [
                "--api-socket",
                "path=/run/api.sock",
                "--event-monitor",
                "path=/run/events.json"
            ]
        );
    }

    #[test]
    fn queues_follow_vcpus_and_direct_is_raw_only() {
        let mut s = VmSpec { cpus: 1, ..spec() };
        for d in &mut s.disks {
            d.direct = true;
        }
        let c = config(&s);
        assert_eq!(c["disks"][0]["num_queues"], json!(1));
        assert_eq!(c["net"][0]["num_queues"], json!(2));
        // qcow2 keeps the page cache.
        assert!(c["disks"][0].get("direct").is_none());
        assert_eq!(c["disks"][1]["direct"], json!(true));

        let c = config(&VmSpec { cpus: 64, ..spec() });
        assert_eq!(c["disks"][0]["num_queues"], json!(8));
        assert_eq!(c["net"][0]["num_queues"], json!(16));
    }

    #[test]
    fn direct_io_probe() {
        let dir = std::env::temp_dir().join(format!("ownlab-vmm-dio-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("disk.raw");
        std::fs::write(&file, vec![0u8; 4096]).unwrap();
        // Whether the test machine's filesystem supports direct I/O varies;
        // the probe must answer without panicking either way.
        let _ = direct_io_supported(&file);
        assert!(!direct_io_supported(&dir.join("missing")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unknown_image_types_are_rejected() {
        let mut s = spec();
        s.disks[0].image_type = "vmdk".into();
        assert!(s.config().is_err());
    }

    #[test]
    fn event_reader_handles_partial_objects() {
        let mut r = EventReader::new("/unused");
        let first = b"{\n  \"timestamp\": {\"secs\": 0},\n  \"source\": \"vm\",\n  \"event\": \"booted\",\n  \"properties\": null\n}\n\n";
        let second = b"{\"source\": \"vm\", \"event\": \"rebooting\", \"properties\": null}";
        r.feed(first);
        r.feed(&second[..10]);
        assert_eq!(r.ready.len(), 1);
        r.feed(&second[10..]);
        let events: Vec<_> = r.ready.drain(..).map(|e| e.event).collect();
        assert_eq!(events, ["booted", "rebooting"]);
        assert_eq!(r.pending, b"");
    }
}
