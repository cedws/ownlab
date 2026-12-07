//! cloud-hypervisor driver.
//!
//! One `cloud-hypervisor` process per instance. The VM is described by a
//! [`VmSpec`] and passed on the command line; the process is then controlled
//! through its REST API socket ([`Api`]) and talks to the guest over hybrid
//! vsock ([`vsock_connect`]): a unix socket where the host writes
//! `CONNECT <port>\n` and the VMM answers `OK <port>\n`.
//!
//! The daemon starts cloud-hypervisor inside its network namespace, so it
//! inherits the TAP devices and needs no privileges beyond `/dev/kvm`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use http::Method;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};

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
}

#[derive(Debug, Clone)]
pub struct NetSpec {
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

/// Where a character device goes.
#[derive(Debug, Clone)]
pub enum Output {
    Off,
    File(PathBuf),
    Socket(PathBuf),
}

impl Output {
    fn arg(&self) -> Result<String> {
        Ok(match self {
            Self::Off => "off".into(),
            Self::File(p) => format!("file={}", path_value(p)?),
            Self::Socket(p) => format!("socket={}", path_value(p)?),
        })
    }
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
    /// Confine the VMM with Landlock to the files in this spec plus
    /// `extra_read_paths` (see [`landlock_supported`]).
    pub landlock: bool,
    /// Files the VMM may read that aren't named in the spec, such as the
    /// backing files of qcow2 disks.
    pub extra_read_paths: Vec<PathBuf>,
    /// A virtio-watchdog device: a guest whose watchdog daemon stops
    /// petting it is reset.
    pub watchdog: bool,
    pub limits: IoLimits,
    pub hotplug: Option<Hotplug>,
}

/// Is Landlock enabled in the running kernel? cloud-hypervisor refuses to
/// start with `--landlock` otherwise.
pub fn landlock_supported() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .is_ok_and(|lsms| lsms.trim().split(',').any(|l| l == "landlock"))
}

/// A path as a cloud-hypervisor option value. Options are comma-separated
/// `key=value` lists, so a comma in a path would be read as another option.
fn path_value(p: &Path) -> Result<String> {
    let s = p
        .to_str()
        .with_context(|| format!("{} is not valid UTF-8", p.display()))?;
    if s.contains(',') {
        bail!("cloud-hypervisor can't use paths containing a comma: {s}");
    }
    Ok(s.to_owned())
}

/// Token-bucket options refilling `rate` units every second.
fn bucket(prefix: &str, rate: u64) -> String {
    format!("{prefix}_size={rate},{prefix}_refill_time=1000")
}

impl VmSpec {
    /// Command-line arguments for `cloud-hypervisor`.
    pub fn args(&self) -> Result<Vec<String>> {
        let cpus = match self.hotplug {
            Some(h) => format!("boot={},max={}", self.cpus, h.max_cpus.max(self.cpus)),
            None => format!("boot={}", self.cpus),
        };
        let memory = match self.hotplug {
            Some(h) => {
                let room = h.max_memory_mib.saturating_sub(self.memory_mib);
                let room = room - room % HOTPLUG_ALIGN_MIB;
                if room == 0 {
                    format!("size={}M", self.memory_mib)
                } else {
                    format!(
                        "size={}M,hotplug_method=virtio-mem,hotplug_size={room}M",
                        self.memory_mib
                    )
                }
            }
            None => format!("size={}M", self.memory_mib),
        };
        let mut a: Vec<String> = vec![
            "--api-socket".into(),
            format!("path={}", path_value(&self.api_socket)?),
            "--cpus".into(),
            cpus,
            "--memory".into(),
            memory,
            "--rng".into(),
            "src=/dev/urandom".into(),
            "--serial".into(),
            self.serial.arg()?,
            "--console".into(),
            self.console.arg()?,
            // Guests return freed memory to the host.
            "--balloon".into(),
            "size=0,free_page_reporting=on".into(),
            // Guest kernel panics are reported as events.
            "--pvpanic".into(),
        ];
        match &self.boot {
            Boot::Kernel {
                kernel,
                initramfs,
                cmdline,
            } => {
                a.extend([
                    "--kernel".into(),
                    path_value(kernel)?,
                    "--initramfs".into(),
                    path_value(initramfs)?,
                    "--cmdline".into(),
                    cmdline.clone(),
                ]);
            }
            Boot::Firmware(fw) => a.extend(["--firmware".into(), path_value(fw)?]),
        }
        let disk_limit = [
            self.limits.disk_bandwidth.map(|r| bucket("bw", r)),
            self.limits.disk_iops.map(|r| bucket("ops", r)),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        let disk_group = (!disk_limit.is_empty() && !self.disks.is_empty()).then_some("disks");
        if let Some(group) = disk_group {
            a.extend([
                "--rate-limit-group".into(),
                format!("{},id={group}", disk_limit.join(",")),
            ]);
        }
        if !self.disks.is_empty() {
            a.push("--disk".into());
            for d in &self.disks {
                let mut s = format!("path={},image_type={}", path_value(&d.path)?, d.image_type);
                if d.readonly {
                    s.push_str(",readonly=on");
                }
                if d.image_type == "qcow2" {
                    s.push_str(",backing_files=on");
                }
                if let Some(serial) = &d.serial {
                    s.push_str(&format!(",serial={serial}"));
                }
                if let Some(group) = disk_group {
                    s.push_str(&format!(",rate_limit_group={group}"));
                }
                a.push(s);
            }
        }
        if !self.nets.is_empty() {
            a.push("--net".into());
            for n in &self.nets {
                let mut s = format!("tap={},mac={}", n.tap, n.mac);
                if let Some(rate) = self.limits.net_bandwidth {
                    s.push(',');
                    s.push_str(&bucket("bw", rate));
                }
                a.push(s);
            }
        }
        if let Some((cid, socket)) = &self.vsock {
            a.extend([
                "--vsock".into(),
                format!("cid={cid},socket={}", path_value(socket)?),
            ]);
        }
        if let Some(serial) = &self.platform_serial {
            a.extend([
                "--platform".into(),
                format!("system_serial_number={serial}"),
            ]);
        }
        if let Some(path) = &self.event_monitor {
            a.extend([
                "--event-monitor".into(),
                format!("path={}", path_value(path)?),
            ]);
        }
        if self.watchdog {
            a.push("--watchdog".into());
        }
        if self.landlock {
            a.push("--landlock".into());
            if !self.extra_read_paths.is_empty() {
                a.push("--landlock-rules".into());
                for p in &self.extra_read_paths {
                    a.push(format!("path={},access=r", path_value(p)?));
                }
            }
        }
        Ok(a)
    }
}

/// Start cloud-hypervisor. Its own diagnostics go to `log_file`.
pub fn spawn(binary: &Path, spec: &VmSpec, log_file: &Path) -> Result<Child> {
    let log = std::fs::File::create(log_file)
        .with_context(|| format!("creating {}", log_file.display()))?;
    let child = Command::new(binary)
        .args(spec.args()?)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .kill_on_drop(false)
        .spawn()
        .with_context(|| format!("starting {}", binary.display()))?;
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

    async fn put(&self, endpoint: &str) -> Result<()> {
        let (status, body) = ownlab_client::unix::request(
            &self.socket,
            Method::PUT,
            &format!("/api/v1/{endpoint}"),
            None,
        )
        .await?;
        if !status.is_success() {
            bail!("{endpoint}: {status} {}", String::from_utf8_lossy(&body));
        }
        Ok(())
    }

    /// Wait until the API socket accepts connections.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if ownlab_client::unix::request(&self.socket, Method::GET, "/api/v1/vmm.ping", None)
                .await
                .is_ok()
            {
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
        let (status, body) =
            ownlab_client::unix::request(&self.socket, Method::GET, "/api/v1/vm.counters", None)
                .await?;
        if !status.is_success() {
            bail!("vm.counters: {status} {}", String::from_utf8_lossy(&body));
        }
        Ok(serde_json::from_slice(&body)?)
    }

    /// Change the number of vCPUs and the memory of a running VM, within
    /// the [`Hotplug`] room it was booted with.
    pub async fn resize(&self, cpus: u32, memory_mib: u64) -> Result<()> {
        let body = serde_json::json!({
            "desired_vcpus": cpus,
            "desired_ram": memory_mib << 20,
        });
        let (status, resp) = ownlab_client::unix::request(
            &self.socket,
            Method::PUT,
            "/api/v1/vm.resize",
            Some(serde_json::to_vec(&body)?),
        )
        .await?;
        if !status.is_success() {
            bail!("vm.resize: {status} {}", String::from_utf8_lossy(&resp));
        }
        Ok(())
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
        let Ok(mut f) = tokio::fs::File::open(&self.path).await else {
            return false;
        };
        if f.seek(std::io::SeekFrom::Start(self.offset)).await.is_err() {
            return false;
        }
        let mut buf = Vec::new();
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

/// Connect to a guest vsock port through cloud-hypervisor's hybrid vsock
/// socket.
pub async fn vsock_connect(socket: &Path, port: u32) -> Result<UnixStream> {
    let mut stream = UnixStream::connect(socket)
        .await
        .with_context(|| format!("connecting to {}", socket.display()))?;
    stream
        .write_all(format!("CONNECT {port}\n").as_bytes())
        .await?;
    // Read the "OK <port>\n" reply byte by byte so no payload is consumed.
    let mut reader = BufReader::with_capacity(1, &mut stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    if !line.starts_with("OK ") {
        bail!("vsock connect to port {port} failed: {}", line.trim());
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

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
                },
                DiskSpec {
                    path: "/vols/v.raw".into(),
                    readonly: true,
                    serial: None,
                    image_type: "raw".into(),
                },
            ],
            nets: vec![NetSpec {
                tap: "olt0".into(),
                mac: "52:54:00:00:00:01".into(),
            }],
            vsock: None,
            serial: Output::Off,
            console: Output::Off,
            api_socket: "/run/api.sock".into(),
            platform_serial: None,
            event_monitor: Some("/run/events.json".into()),
            landlock: true,
            extra_read_paths: vec!["/images/base.img".into()],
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

    /// The value following `flag`, or every value up to the next flag.
    fn values(args: &[String], flag: &str) -> Vec<String> {
        let i = args.iter().position(|a| a == flag).expect(flag);
        args[i + 1..]
            .iter()
            .take_while(|a| !a.starts_with("--"))
            .cloned()
            .collect()
    }

    #[test]
    fn renders_limits_hotplug_and_sandbox() {
        let a = spec().args().unwrap();
        assert_eq!(values(&a, "--cpus"), ["boot=2,max=8"]);
        // 4196 - 512 = 3684 MiB of room, aligned down to 128 MiB.
        assert_eq!(
            values(&a, "--memory"),
            ["size=512M,hotplug_method=virtio-mem,hotplug_size=3584M"]
        );
        assert_eq!(
            values(&a, "--rate-limit-group"),
            ["bw_size=52428800,bw_refill_time=1000,ops_size=1000,ops_refill_time=1000,id=disks"]
        );
        let disks = values(&a, "--disk");
        assert!(
            disks.iter().all(|d| d.ends_with(",rate_limit_group=disks")),
            "{disks:?}"
        );
        assert_eq!(
            values(&a, "--net"),
            ["tap=olt0,mac=52:54:00:00:00:01,bw_size=10485760,bw_refill_time=1000"]
        );
        assert_eq!(
            values(&a, "--landlock-rules"),
            ["path=/images/base.img,access=r"]
        );
        for flag in ["--landlock", "--watchdog", "--pvpanic"] {
            assert!(a.iter().any(|x| x == flag), "{flag}");
        }
        assert_eq!(values(&a, "--event-monitor"), ["path=/run/events.json"]);
    }

    #[test]
    fn plain_spec_has_no_optional_flags() {
        let s = VmSpec {
            landlock: false,
            watchdog: false,
            limits: IoLimits::default(),
            hotplug: None,
            event_monitor: None,
            ..spec()
        };
        let a = s.args().unwrap();
        assert_eq!(values(&a, "--cpus"), ["boot=2"]);
        assert_eq!(values(&a, "--memory"), ["size=512M"]);
        for flag in [
            "--landlock",
            "--landlock-rules",
            "--watchdog",
            "--rate-limit-group",
        ] {
            assert!(!a.iter().any(|x| x == flag), "{flag}");
        }
        assert!(
            values(&a, "--disk")
                .iter()
                .all(|d| !d.contains("rate_limit"))
        );
    }

    #[test]
    fn paths_with_commas_are_rejected() {
        let mut s = spec();
        s.disks[0].path = "/vms/a,backing_files=on".into();
        assert!(s.args().is_err());
        let mut s = spec();
        s.extra_read_paths = vec!["/x,access=rw".into()];
        assert!(s.args().is_err());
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
