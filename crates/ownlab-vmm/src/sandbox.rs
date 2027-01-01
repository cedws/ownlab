//! What a VMM process can reach, should its guest take it over.
//!
//! Landlock and seccomp, which cloud-hypervisor sets up itself, leave it able
//! to connect to unix sockets and to signal processes of its user: the
//! daemon's, and every other VM's. So each VMM also gets namespaces of its
//! own before it starts:
//!
//! - **mount**: a root with nothing but its VM's files, at the paths they
//!   have on the host, so that no one else's sockets or files exist there.
//! - **PID**: no process but its own.
//! - **network**: no interface at all. Its TAPs are open file descriptors,
//!   handed over by the daemon ([`crate::start`]).
//! - **IPC and UTS**.
//! - **user**: it isn't root there, and so has no capabilities.
//!
//! A PID namespace is for the children of the thread that makes it, so each
//! VMM is started by a thread of its own. That stays as long as the VMM does,
//! which is told of its parent's death when that thread ends.

// `pre_exec`, `unshare`, and system calls that rustix lacks.
#![allow(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use rustix::event::{PollFd, PollFlags};
use rustix::fs::{Mode, OFlags};
use rustix::mount::{MountFlags, MountPropagationFlags, UnmountFlags};
use rustix::process::{Pid, PidfdFlags, Signal};
use rustix::thread::UnshareFlags;
use tokio::process::{Child, Command};

/// Who the VMM is in its user namespace: not root, who would get
/// capabilities.
const INSIDE_ID: u32 = 1000;

/// Where a program that isn't static finds its libraries.
const LIBRARIES: [&str; 6] = [
    "/nix/store",
    "/usr",
    "/lib",
    "/lib32",
    "/lib64",
    "/etc/ld.so.cache",
];

/// Of the host's own files, those cloud-hypervisor opens. What isn't there
/// (on other architectures) it doesn't need.
const SYSTEM: [(&str, Access); 4] = [
    ("/dev/kvm", Access::Write),
    ("/dev/urandom", Access::Read),
    ("/dev/null", Access::Write),
    ("/sys/devices/system/cpu/cpu0/cache", Access::Read),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    Read,
    Write,
}

/// The files of a VMM, by the path it knows each by.
#[derive(Debug, Default)]
pub struct Files(BTreeMap<PathBuf, Access>);

impl Files {
    /// Something given both ways can be written.
    pub fn add(&mut self, path: &Path, access: Access) {
        let known = self.0.entry(path.to_owned()).or_insert(access);
        *known = access.max(*known);
    }

    /// The paths to mount. What is in a directory that is there anyway, as
    /// writable as that is, isn't mounted again: Landlock still tells them
    /// apart.
    fn outermost(&self) -> impl Iterator<Item = (&Path, Access)> {
        self.0.iter().filter_map(|(path, access)| {
            let covered = path.ancestors().skip(1).any(|dir| {
                self.0.get(dir).is_some_and(|a| a >= access)
                    && path.strip_prefix(dir).is_ok_and(|rest| {
                        rest.components().all(|c| matches!(c, Component::Normal(_)))
                    })
                    // A symlink there can lead out of it.
                    && std::fs::canonicalize(path)
                        .and_then(|p| Ok(p.starts_with(std::fs::canonicalize(dir)?)))
                        .unwrap_or(false)
            });
            (!covered).then_some((path.as_path(), *access))
        })
    }
}

/// One thing in the new root.
#[derive(Debug)]
struct Mount {
    /// Under [`OLD`].
    from: CString,
    to: CString,
    /// The directories above `to`, outermost first.
    above: Vec<CString>,
    is_dir: bool,
    access: Access,
}

/// Where the host's root is while the new one is made.
const OLD: &str = "/.host";
const OLD_C: &CStr = c"/.host";

impl Mount {
    /// `None` if there is nothing at `path`.
    fn new(path: &Path, access: Access) -> Result<Option<Self>> {
        // Symlinks would be followed in the new root, which lacks the rest.
        let real = match std::fs::canonicalize(path) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("resolving {}", path.display())),
        };
        let is_dir = real.is_dir();
        let to = Path::new("/").join(path);
        let mut above: Vec<CString> = to
            .ancestors()
            .skip(1)
            .filter(|p| *p != Path::new("/"))
            .map(c_path)
            .collect::<Result<_>>()?;
        above.reverse();
        let mut from = std::ffi::OsString::from(OLD);
        from.push(&real);
        Ok(Some(Self {
            from: c_path(Path::new(&from))?,
            to: c_path(&to)?,
            above,
            is_dir,
            access,
        }))
    }
}

fn c_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("{} has a zero byte", path.display()))
}

/// Everything needed to enter the sandbox, made before forking: after that,
/// only system calls are safe.
#[derive(Debug)]
struct Sandbox {
    /// A directory to put the new root on.
    root: CString,
    mounts: Vec<Mount>,
    uid_map: String,
    gid_map: String,
    /// The daemon.
    parent: OwnedFd,
}

/// Is the program linked to shared libraries? Also true of what isn't an ELF
/// file, such as a script.
fn needs_libraries(program: &Path) -> Result<bool> {
    const PT_INTERP: u32 = 3;
    let data = std::fs::read(program).with_context(|| format!("reading {}", program.display()))?;
    let interpreter = || -> Option<bool> {
        let number = |at: usize, len: usize| -> Option<usize> {
            let bytes = data.get(at..at.checked_add(len)?)?;
            Some(bytes.iter().rev().fold(0, |n, b| n << 8 | usize::from(*b)))
        };
        // 64-bit and little-endian, as everything ownlab runs on.
        if !data.starts_with(b"\x7fELF\x02\x01") {
            return None;
        }
        let (table, size, count) = (number(32, 8)?, number(54, 2)?, number(56, 2)?);
        for i in 0..count {
            if number(table.checked_add(i * size)?, 4)? == PT_INTERP as usize {
                return Some(true);
            }
        }
        Some(false)
    };
    Ok(interpreter().unwrap_or(true))
}

impl Sandbox {
    fn new(program: &Path, root: &Path, files: &Files) -> Result<Self> {
        let mut mounts = Vec::new();
        for (path, access) in files.outermost() {
            let mount = Mount::new(path, access)?;
            mounts.push(mount.with_context(|| format!("{} does not exist", path.display()))?);
        }
        let mut system: BTreeSet<(&Path, Access)> =
            SYSTEM.iter().map(|(p, a)| (Path::new(*p), *a)).collect();
        system.insert((program, Access::Read));
        if needs_libraries(program)? {
            system.extend(LIBRARIES.iter().map(|p| (Path::new(*p), Access::Read)));
        }
        let covered = |p: &Path, all: &BTreeSet<(&Path, Access)>| {
            (p.ancestors().skip(1)).any(|dir| all.contains(&(dir, Access::Read)))
        };
        for (path, access) in &system {
            if !covered(path, &system) {
                mounts.extend(Mount::new(path, *access)?);
            }
        }
        // What is in another one goes on top of it.
        mounts.sort_by_key(|m| m.above.len());
        let map = |id: u32| format!("{INSIDE_ID} {id} 1");
        Ok(Self {
            root: c_path(&std::fs::canonicalize(root)?)?,
            mounts,
            uid_map: map(rustix::process::geteuid().as_raw()),
            gid_map: map(rustix::process::getegid().as_raw()),
            parent: rustix::process::pidfd_open(rustix::process::getpid(), PidfdFlags::empty())?,
        })
    }

    /// Enter it. Only makes system calls, as the child of a process with
    /// threads must.
    fn enter(&self) -> io::Result<()> {
        // Nothing the daemon has open goes along (the standard streams do).
        // SAFETY: only marks descriptors to be closed by exec.
        let marked = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        };
        if marked < 0 {
            return Err(io::Error::last_os_error());
        }
        let proc = rustix::fs::open(
            c"/proc/self",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;

        // SAFETY: this process has only this thread, and no descriptor table
        // is unshared.
        unsafe {
            rustix::thread::unshare_unsafe(
                UnshareFlags::NEWNS
                    | UnshareFlags::NEWNET
                    | UnshareFlags::NEWIPC
                    | UnshareFlags::NEWUTS,
            )?;
        }
        rustix::system::sethostname(b"vmm")?;
        self.make_root()?;

        // SAFETY: as above.
        unsafe { rustix::thread::unshare_unsafe(UnshareFlags::NEWUSER)? };
        for (file, text) in [
            (c"setgroups", "deny"),
            (c"uid_map", self.uid_map.as_str()),
            (c"gid_map", self.gid_map.as_str()),
        ] {
            let file =
                rustix::fs::openat(&proc, file, OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty())?;
            rustix::io::write(&file, text.as_bytes())?;
        }
        rustix::thread::set_no_new_privs(true)?;

        // A VMM outliving its daemon would keep its guest (and the guest's
        // volumes) running next to the instance that replaces it. Last,
        // since changing who one is undoes it.
        rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
        // The daemon may have died before that. Its PID means nothing here.
        let mut parent = [PollFd::new(&self.parent, PollFlags::IN)];
        if rustix::event::poll(&mut parent, Some(&rustix::event::Timespec::default()))? > 0 {
            return Err(rustix::io::Errno::SRCH.into());
        }
        Ok(())
    }

    /// Have a root with only [`Self::mounts`].
    fn make_root(&self) -> io::Result<()> {
        use rustix::mount::{mount, mount_change, unmount};
        let dir_mode = Mode::from_raw_mode(0o755);
        let mkdir = |path: &CStr| match rustix::fs::mkdir(path, dir_mode) {
            Err(rustix::io::Errno::EXIST) => Ok(()),
            r => r,
        };

        mount_change(
            c"/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )?;
        mount(
            c"tmpfs",
            &self.root,
            c"tmpfs",
            MountFlags::NOSUID | MountFlags::NODEV,
            Some(c"mode=0755,size=1m"),
        )?;
        rustix::process::chdir(&self.root)?;
        mkdir(c".host")?;
        rustix::process::pivot_root(c".", c".host")?;
        rustix::process::chdir(c"/")?;

        for m in &self.mounts {
            for dir in &m.above {
                mkdir(dir)?;
            }
            if m.is_dir {
                mkdir(&m.to)?;
            } else {
                rustix::fs::open(
                    &m.to,
                    OFlags::CREATE | OFlags::RDONLY | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o644),
                )?;
            }
            rustix::mount::mount_bind_recursive(&m.from, &m.to)?;
            if m.access == Access::Read {
                read_only(&m.to, true)?;
            }
        }
        unmount(OLD_C, UnmountFlags::DETACH)?;
        rustix::fs::rmdir(OLD_C)?;
        read_only(c"/", false)
    }
}

/// Make a mount (and those below it) read-only.
fn read_only(path: &CStr, below: bool) -> io::Result<()> {
    let attr = libc::mount_attr {
        attr_set: libc::MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let flags = if below { libc::AT_RECURSIVE } else { 0 };
    // SAFETY: the path and the attributes outlive the call, and the size is
    // theirs.
    let r = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            path.as_ptr(),
            flags,
            &raw const attr,
            size_of::<libc::mount_attr>(),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Start `cmd`, which runs `program`, with nothing but `files` (and what it
/// needs of the system). `root` is any directory.
///
/// It is killed when the daemon dies, however that dies.
pub async fn spawn(mut cmd: Command, program: &Path, root: &Path, files: &Files) -> Result<Child> {
    let sandbox = Sandbox::new(program, root, files)?;
    // SAFETY: `enter` only makes system calls with what was made before.
    unsafe {
        cmd.pre_exec(move || sandbox.enter());
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    let runtime = tokio::runtime::Handle::current();
    std::thread::Builder::new()
        .name("vmm-parent".into())
        .spawn(move || {
            let _runtime = runtime.enter();
            let started = start(&mut cmd);
            let process = started
                .as_ref()
                .ok()
                .map(|(_, process)| process.try_clone());
            let _ = tx.send(started.map(|(child, _)| child));
            match process {
                Some(Ok(process)) => wait(&process),
                // Better a thread too many than a VM killed.
                Some(Err(_)) => loop {
                    std::thread::park();
                },
                None => {}
            }
        })
        .context("making a thread to start the VMM")?;
    let child = rx.await.context("the thread that starts the VMM is gone")?;
    child.context("entering the VMM's sandbox, or running it in there")
}

/// Start `cmd` as the first process of a PID namespace, which then is the one
/// for every process this thread starts: there is no way back.
fn start(cmd: &mut Command) -> io::Result<(Child, OwnedFd)> {
    // SAFETY: no descriptor table is unshared.
    unsafe { rustix::thread::unshare_unsafe(UnshareFlags::NEWPID) }?;
    let child = cmd.spawn()?;
    // Nobody waits for it before it is handed over, so the PID is its own.
    let pid = child.id().and_then(|id| i32::try_from(id).ok());
    let pid = pid.and_then(Pid::from_raw).ok_or(rustix::io::Errno::SRCH)?;
    let process = rustix::process::pidfd_open(pid, PidfdFlags::empty())?;
    Ok((child, process))
}

/// Until the process ends.
fn wait(process: &OwnedFd) {
    let mut process = [PollFd::new(process, PollFlags::IN)];
    while !matches!(rustix::event::poll(&mut process, None), Ok(1..)) {}
}
