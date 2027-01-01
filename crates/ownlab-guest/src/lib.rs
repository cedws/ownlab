//! Guest init: PID 1 inside an ownlab container microVM.
//!
//! The daemon packs the `ownlab` binary itself into a small initramfs together
//! with the kernel modules it needs. On boot this module:
//!
//! 1. Mounts `/dev`, `/proc`, `/sys` and loads modules (erofs, overlay,
//!    vsock).
//! 2. Finds its disks by virtio serial, reads the [`GuestConfig`] from the
//!    config disk.
//! 3. Assembles the root filesystem: `overlay(lower = EROFS image,
//!    upper = scratch disk)`, mounts volumes, `/proc`, `/sys`, `/dev`.
//! 4. Configures network interfaces (static, pinned by the daemon), the
//!    hostname, `/etc/resolv.conf`, and `/etc/hosts`.
//! 5. Switches root, starts the workload with its output on the virtio
//!    console (`hvc0`), and serves the vsock agent (`exec`, `stop`).
//! 6. When the workload exits, prints [`EXIT_MARKER`] with the exit code on
//!    the serial console and powers off.
//!
//! Full VMs (`kind = "vm"`) don't use this; they boot their own OS.
//!
//! [`GuestConfig`]: ownlab_api::guest::GuestConfig
//! [`EXIT_MARKER`]: ownlab_api::guest::EXIT_MARKER

mod adopt;
mod agent;
mod boot;
mod mounts;
mod net;
mod output;
mod reaper;
mod user;

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use ownlab_api::guest::{EXIT_MARKER, GuestConfig};
use rustix::process::{Pid, Signal};

/// Log a line to the serial console (init's stderr is `/dev/console`).
macro_rules! log {
    ($($arg:tt)*) => {{
        eprintln!("ownlab-init: {}", format_args!($($arg)*));
    }};
}
pub(crate) use log;

/// State shared between the main thread and the agent.
#[derive(Debug)]
pub(crate) struct Guest {
    pub config: GuestConfig,
    pub uid: u32,
    pub gid: u32,
    pub reaper: reaper::Reaper,
    /// The main workload process.
    pub main: std::sync::Mutex<Main>,
    /// Who the guest is now ([`adopt`]).
    pub identity: std::sync::Mutex<ownlab_api::guest::Identity>,
}

/// Where the main workload process is in its life.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Main {
    /// Not started yet.
    Starting,
    /// Asked to stop before it started: it is stopped as soon as it is.
    StopRequested,
    Running(Pid),
}

impl Main {
    /// It has started as `pid`. Returns whether it is to be stopped.
    fn started(&mut self, pid: Pid) -> bool {
        matches!(
            std::mem::replace(self, Self::Running(pid)),
            Self::StopRequested
        )
    }

    /// It is to stop. Returns it if it runs; otherwise it is stopped as soon
    /// as it does.
    pub(crate) fn stop(&mut self) -> Option<Pid> {
        if let Self::Running(pid) = self {
            return Some(*pid);
        }
        *self = Self::StopRequested;
        None
    }
}

/// Enter guest-init mode. Never returns.
pub fn run() -> ! {
    let code = match boot_and_run() {
        Ok(code) => code,
        Err(e) => {
            log!("fatal: {e:#}");
            ownlab_api::guest::INIT_FAILED
        }
    };
    shutdown(code)
}

fn boot_and_run() -> Result<i32> {
    let mut config = boot::boot().context("boot")?;
    let (uid, gid) = user::resolve(&config.user).context("resolving user")?;
    // What programs expect of a container, unless the image or workload
    // set them.
    for (k, v) in [
        ("HOME", user::home(uid)),
        ("HOSTNAME", config.hostname.clone()),
    ] {
        if !config
            .env
            .iter()
            .any(|e| e.split_once('=').is_some_and(|(n, _)| n == k))
        {
            config.env.push(format!("{k}={v}"));
        }
    }

    let guest = Arc::new(Guest {
        identity: std::sync::Mutex::new(config.identity()),
        config,
        uid,
        gid,
        reaper: reaper::Reaper::start(),
        main: std::sync::Mutex::new(Main::Starting),
    });

    agent::start(Arc::clone(&guest));
    online_hotplugged_cpus();

    let workdir = &guest.config.workdir;
    if !workdir.is_empty() {
        let _ = std::fs::create_dir_all(workdir);
    }

    let console = open_app_console();
    let Some(program) = guest.config.argv.first() else {
        anyhow::bail!("no command to run: the image has no entrypoint or cmd");
    };

    let mut cmd = Command::new(program);
    cmd.args(&guest.config.argv[1..])
        .env_clear()
        .envs(env_pairs(&guest.config.env))
        .current_dir(if workdir.is_empty() { "/" } else { workdir })
        .stdin(Stdio::null())
        .stdout(console.try_clone().map_or(Stdio::inherit(), Stdio::from))
        .stderr(Stdio::from(console));
    user::apply(&mut cmd, uid, gid);

    let reaper::Spawned { pid, exited, .. } = guest
        .reaper
        .spawn(&mut cmd)
        .with_context(|| format!("starting {program}"))?;
    let stop = guest.main.lock().expect("lock").started(pid);
    log!(
        "started {:?} as pid {}",
        guest.config.argv,
        pid.as_raw_nonzero()
    );
    if stop {
        agent::terminate(&guest, pid);
    }

    let code = exited.recv().unwrap_or(255);
    log!("workload exited with code {code}");
    Ok(code)
}

/// Bring vCPUs added by a live resize online. The kernel adds hot-plugged
/// CPUs offline and leaves onlining to userspace (udev on a full OS).
fn online_hotplugged_cpus() {
    let spawned = std::thread::Builder::new()
        .name("cpu-hotplug".into())
        .spawn(|| {
            loop {
                for entry in std::fs::read_dir("/sys/devices/system/cpu")
                    .into_iter()
                    .flatten()
                    .flatten()
                {
                    let name = entry.file_name();
                    let is_cpu = name
                        .to_str()
                        .and_then(|n| n.strip_prefix("cpu"))
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
                    let online = entry.path().join("online");
                    if is_cpu
                        && std::fs::read_to_string(&online).is_ok_and(|v| v.trim() == "0")
                        && std::fs::write(&online, "1").is_ok()
                    {
                        log!("onlined {}", name.to_string_lossy());
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
    if let Err(e) = spawned {
        log!("cannot watch for hot-plugged CPUs: {e}");
    }
}

/// Where the workload's stdout/stderr go: the virtio console, which the
/// daemon records as the instance log.
fn open_app_console() -> std::fs::File {
    for path in ["/dev/hvc0", "/dev/console"] {
        if let Ok(f) = std::fs::OpenOptions::new().write(true).open(path) {
            return f;
        }
    }
    std::fs::File::create("/dev/null").expect("/dev/null")
}

pub(crate) fn env_pairs(env: &[String]) -> Vec<(String, String)> {
    env.iter()
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// Report the exit code, stop everything, and power off.
fn shutdown(code: i32) -> ! {
    // The daemon parses this line from the serial log.
    let _ = writeln!(std::io::stderr(), "{EXIT_MARKER}{code}");

    kill_all(Signal::TERM);
    // Give processes up to 500ms to exit, but don't wait if they're gone.
    for _ in 0..50 {
        if !other_processes() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    kill_all(Signal::KILL);
    rustix::fs::sync();
    unmount_volumes();

    let _ = rustix::system::reboot(rustix::system::RebootCommand::PowerOff);
    // Only reached if reboot failed; PID 1 must never exit.
    loop {
        std::thread::park();
    }
}

/// Are there user processes besides init? (Kernel threads have an empty
/// cmdline.)
fn other_processes() -> bool {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return false;
    };
    dir.flatten().any(|e| {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            return false;
        };
        pid != 1
            && std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| !c.is_empty())
            && std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
                !s.rsplit(')')
                    .next()
                    .is_some_and(|rest| rest.trim_start().starts_with('Z'))
            })
    })
}

/// Unmount ext4 volumes so their journals are clean (a later read-only
/// attach can't replay them). Scratch and the root overlay are discarded.
fn unmount_volumes() {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
        return;
    };
    let targets: Vec<&str> = mounts
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (_, target, fstype) = (f.next()?, f.next()?, f.next()?);
            (fstype == "ext4" && target != "/").then_some(target)
        })
        .collect();
    for t in targets.iter().rev() {
        let _ = rustix::mount::unmount(*t, rustix::mount::UnmountFlags::empty());
    }
    rustix::fs::sync();
}

fn kill_all(sig: Signal) {
    // SAFETY: kill(-1, sig) has no memory-safety preconditions; as PID 1 it
    // signals every other process in the guest.
    unsafe {
        libc::kill(-1, sig.as_raw());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The model is `proofs/Ownlab/Guest.lean`.
    #[test]
    fn stops_are_kept_as_the_model_says() {
        for line in include_str!("../testdata/stops.txt").lines().skip(2) {
            let (events, want) = line.split_once(" = ").unwrap();
            let pid = Pid::from_raw(7).unwrap();
            let mut main = Main::Starting;
            let told = events.split(',').map(|e| match e {
                "started" => main.started(pid),
                _ => main.stop() == Some(pid),
            });
            let told: Vec<String> = told.map(|t| t.to_string()).collect();
            assert_eq!(told.join(","), want, "{line}");
        }
    }
}
