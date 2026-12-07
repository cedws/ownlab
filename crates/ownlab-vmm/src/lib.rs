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

/// Where a character device goes.
#[derive(Debug, Clone)]
pub enum Output {
    Off,
    File(PathBuf),
    Socket(PathBuf),
}

impl Output {
    fn arg(&self) -> String {
        match self {
            Self::Off => "off".into(),
            Self::File(p) => format!("file={}", p.display()),
            Self::Socket(p) => format!("socket={}", p.display()),
        }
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
}

impl VmSpec {
    /// Command-line arguments for `cloud-hypervisor`.
    pub fn args(&self) -> Vec<String> {
        let mut a: Vec<String> = vec![
            "--api-socket".into(),
            format!("path={}", self.api_socket.display()),
            "--cpus".into(),
            format!("boot={}", self.cpus),
            "--memory".into(),
            format!("size={}M", self.memory_mib),
            "--rng".into(),
            "src=/dev/urandom".into(),
            "--serial".into(),
            self.serial.arg(),
            "--console".into(),
            self.console.arg(),
        ];
        match &self.boot {
            Boot::Kernel {
                kernel,
                initramfs,
                cmdline,
            } => {
                a.extend([
                    "--kernel".into(),
                    kernel.display().to_string(),
                    "--initramfs".into(),
                    initramfs.display().to_string(),
                    "--cmdline".into(),
                    cmdline.clone(),
                ]);
            }
            Boot::Firmware(fw) => a.extend(["--firmware".into(), fw.display().to_string()]),
        }
        if !self.disks.is_empty() {
            a.push("--disk".into());
            for d in &self.disks {
                let mut s = format!("path={},image_type={}", d.path.display(), d.image_type);
                if d.readonly {
                    s.push_str(",readonly=on");
                }
                if d.image_type == "qcow2" {
                    s.push_str(",backing_files=on");
                }
                if let Some(serial) = &d.serial {
                    s.push_str(&format!(",serial={serial}"));
                }
                a.push(s);
            }
        }
        if !self.nets.is_empty() {
            a.push("--net".into());
            for n in &self.nets {
                a.push(format!("tap={},mac={}", n.tap, n.mac));
            }
        }
        if let Some((cid, socket)) = &self.vsock {
            a.extend([
                "--vsock".into(),
                format!("cid={cid},socket={}", socket.display()),
            ]);
        }
        if let Some(serial) = &self.platform_serial {
            a.extend([
                "--platform".into(),
                format!("system_serial_number={serial}"),
            ]);
        }
        a
    }
}

/// Start cloud-hypervisor. Its own diagnostics go to `log_file`.
pub fn spawn(binary: &Path, spec: &VmSpec, log_file: &Path) -> Result<Child> {
    let log = std::fs::File::create(log_file)
        .with_context(|| format!("creating {}", log_file.display()))?;
    let child = Command::new(binary)
        .args(spec.args())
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

    /// ACPI/GPIO power button: a full OS shuts down cleanly.
    pub async fn power_button(&self) -> Result<()> {
        self.put("vm.power-button").await
    }

    /// Stop the VMM process.
    pub async fn shutdown_vmm(&self) -> Result<()> {
        self.put("vmm.shutdown").await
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
