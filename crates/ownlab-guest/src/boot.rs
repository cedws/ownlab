//! Early boot: mounts, modules, disks, root filesystem, switch root.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use ownlab_api::guest::{CONFIG_DISK_SERIAL, GuestConfig, ROOT_DISK_SERIAL, SCRATCH_DISK_SERIAL};
use rustix::mount::{MountFlags, mount, mount_bind, mount_move};

use crate::log;

const NEW_ROOT: &str = "/mnt/root";

pub fn boot() -> Result<GuestConfig> {
    mount_early()?;
    load_modules();

    let disks = wait_for_disks(&[CONFIG_DISK_SERIAL, ROOT_DISK_SERIAL, SCRATCH_DISK_SERIAL])?;
    let config = read_config(&disks[CONFIG_DISK_SERIAL])?;
    if config.nested_containers {
        load_module_list("nested-order");
    }
    log!(
        "instance {} ({}/{})",
        config.instance,
        config.project,
        config.workload
    );

    assemble_root(&disks)?;
    // Volumes may lie in these (`/run/...`), which would hide them after.
    mount_api_filesystems()?;
    mount_volumes(&config, &disks)?;
    write_etc(&config)?;

    rustix::system::sethostname(config.hostname.as_bytes()).context("sethostname")?;
    crate::net::configure(&config.interfaces).context("network")?;

    switch_root()?;
    Ok(config)
}

fn mkdir(path: impl AsRef<Path>) -> Result<()> {
    fs::create_dir_all(path.as_ref()).with_context(|| format!("mkdir {}", path.as_ref().display()))
}

fn mount_fs(src: &str, target: &str, fstype: &str, flags: MountFlags, data: &str) -> Result<()> {
    mkdir(target)?;
    let data = std::ffi::CString::new(data)?;
    let data = if data.is_empty() {
        None
    } else {
        Some(data.as_c_str())
    };
    mount(src, target, fstype, flags, data)
        .with_context(|| format!("mount {fstype} {src} on {target}"))
}

fn mount_early() -> Result<()> {
    mount_fs(
        "devtmpfs",
        "/dev",
        "devtmpfs",
        MountFlags::NOSUID,
        "mode=0755",
    )?;
    mount_fs(
        "proc",
        "/proc",
        "proc",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        "",
    )?;
    mount_fs(
        "sysfs",
        "/sys",
        "sysfs",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        "",
    )?;
    Ok(())
}

/// Load the modules listed (in dependency order) in `/lib/modules/order`.
fn load_modules() {
    load_module_list("order");
}

/// Load the modules listed in `/lib/modules/<list>` (in the initramfs).
fn load_module_list(list: &str) {
    let Ok(order) = fs::read_to_string(Path::new("/lib/modules").join(list)) else {
        return;
    };
    for name in order.lines().filter(|l| !l.is_empty()) {
        let path = Path::new("/lib/modules").join(name);
        if let Err(e) = finit_module(&path) {
            log!("loading {name}: {e}");
        }
    }
}

fn finit_module(path: &Path) -> std::io::Result<()> {
    const MODULE_INIT_COMPRESSED_FILE: libc::c_int = 4;
    let file = fs::File::open(path)?;
    let flags = if path
        .extension()
        .is_some_and(|e| e == "xz" || e == "zst" || e == "gz")
    {
        MODULE_INIT_COMPRESSED_FILE
    } else {
        0
    };
    // SAFETY: finit_module takes a valid fd (kept open by `file`), a
    // NUL-terminated (empty) parameter string, and integer flags.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_finit_module,
            file.as_raw_fd(),
            c"".as_ptr(),
            flags,
        )
    };
    if ret == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EEXIST) {
        Ok(())
    } else {
        Err(err)
    }
}

/// Map virtio-blk serial -> `/dev/vdX`, waiting until `required` exist.
fn wait_for_disks(required: &[&str]) -> Result<HashMap<String, PathBuf>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut disks = HashMap::new();
        for entry in fs::read_dir("/sys/block")
            .context("listing /sys/block")?
            .flatten()
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Ok(serial) = fs::read_to_string(entry.path().join("serial")) {
                disks.insert(serial.trim().to_owned(), PathBuf::from("/dev").join(&name));
            }
        }
        if required.iter().all(|s| disks.contains_key(*s)) {
            return Ok(disks);
        }
        if Instant::now() > deadline {
            bail!(
                "missing disks: found {:?}, need {required:?}",
                disks.keys().collect::<Vec<_>>()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn read_config(dev: &Path) -> Result<GuestConfig> {
    let mut f = fs::File::open(dev).with_context(|| format!("open {}", dev.display()))?;
    let mut len = [0u8; 8];
    f.read_exact(&mut len)?;
    let len = usize::try_from(u64::from_le_bytes(len)).context("config length")?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).context("parsing guest config")
}

fn assemble_root(disks: &HashMap<String, PathBuf>) -> Result<()> {
    let root_dev = disks[ROOT_DISK_SERIAL].to_string_lossy().into_owned();
    let scratch_dev = disks[SCRATCH_DISK_SERIAL].to_string_lossy().into_owned();

    mount_fs(&root_dev, "/mnt/lower", "erofs", MountFlags::RDONLY, "").map_err(|e| {
        if e.root_cause().downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NODEV) {
            e.context(
                "the guest kernel has no erofs support; build it in, or set `kernel_modules` \
                 in the daemon's config.toml to the kernel's /lib/modules/<version>",
            )
        } else {
            e
        }
    })?;
    mount_fs(
        &scratch_dev,
        "/mnt/scratch",
        "ext4",
        MountFlags::empty(),
        "",
    )?;
    mkdir("/mnt/scratch/upper")?;
    mkdir("/mnt/scratch/work")?;
    mount_fs(
        "overlay",
        NEW_ROOT,
        "overlay",
        MountFlags::empty(),
        "lowerdir=/mnt/lower,upperdir=/mnt/scratch/upper,workdir=/mnt/scratch/work",
    )
}

fn in_root(path: &str) -> String {
    format!("{NEW_ROOT}/{}", path.trim_start_matches('/'))
}

fn mount_volumes(config: &GuestConfig, disks: &HashMap<String, PathBuf>) -> Result<()> {
    let root = Path::new(NEW_ROOT);
    let paths: Vec<&str> = config.mounts.iter().map(|m| m.path.as_str()).collect();
    for (i, place) in crate::mounts::places(root, &paths)? {
        let m = &config.mounts[i];
        // The volume it lies in, if it does, may have links of its own.
        let place = crate::mounts::resolve(root, &place.to_string_lossy())?;
        let target = root.join(place).to_string_lossy().into_owned();
        let dev = disks
            .get(&m.serial)
            .with_context(|| format!("volume disk {} not found", m.serial))?;
        // `noload`: a read-only device can't replay a journal left dirty
        // by an unclean shutdown of a previous writer.
        let (flags, data) = if m.read_only {
            (MountFlags::RDONLY, "noload")
        } else {
            (MountFlags::empty(), "")
        };
        mount_fs(&dev.to_string_lossy(), &target, "ext4", flags, data)?;
        if !m.read_only
            && let Err(e) = grow_ext4(dev, &target)
        {
            log!("growing the filesystem on {}: {e:#}", m.path);
        }
        log!("mounted volume {} on {}", m.serial, m.path);
    }
    Ok(())
}

/// Grow a mounted ext4 filesystem to its whole device, which is larger
/// than the filesystem once the volume's size was raised. Does nothing if it
/// already fills it.
fn grow_ext4(dev: &std::path::Path, mounted: &str) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    /// `_IOW('f', 16, __u64)`: the new size in blocks.
    const EXT4_IOC_RESIZE_FS: libc::Ioctl = 0x4008_6610;

    let bytes = disk_size(dev)?;
    let dir = std::fs::File::open(mounted)?;
    let blocks: u64 = bytes / rustix::fs::fstatvfs(&dir)?.f_frsize;
    // SAFETY: `dir` is open on an ext4 filesystem, and the request reads
    // one u64 from the pointer.
    let ret = unsafe { libc::ioctl(dir.as_raw_fd(), EXT4_IOC_RESIZE_FS, &raw const blocks) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// How long the kernel gets to notice that a disk has become larger.
const GROW_WAIT: Duration = Duration::from_secs(10);

/// Grow a volume that is in use, once its disk has `size` bytes.
pub fn grow_volume(config: &GuestConfig, serial: &str, size: u64) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    /// ext4 refuses to resize while it is resizing.
    static GROWING: std::sync::Mutex<()> = std::sync::Mutex::new(());

    let _growing = GROWING.lock().expect("lock");
    let mount = config
        .mounts
        .iter()
        .find(|m| m.serial == serial)
        .with_context(|| format!("no volume {serial}"))?;
    let disks = wait_for_disks(&[serial])?;
    let dev = &disks[serial];
    let deadline = Instant::now() + GROW_WAIT;
    while disk_size(dev)? < size {
        if Instant::now() > deadline {
            bail!("{} did not become larger", dev.display());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // The workload may have unmounted it, or mounted something over it.
    if fs::metadata(&mount.path)?.dev() != fs::metadata(dev)?.rdev() {
        bail!("the volume is no longer what is mounted on {}", mount.path);
    }
    grow_ext4(dev, &mount.path)?;
    log!("grew the filesystem on {}", mount.path);
    Ok(())
}

/// A block device's size in bytes.
fn disk_size(dev: &Path) -> Result<u64> {
    use std::io::{Seek as _, SeekFrom};
    Ok(fs::File::open(dev)?.seek(SeekFrom::End(0))?)
}

fn mount_api_filesystems() -> Result<()> {
    let nosuid = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    mount_fs("proc", &in_root("/proc"), "proc", nosuid, "")?;
    mount_fs("sysfs", &in_root("/sys"), "sysfs", nosuid, "")?;
    mount_fs(
        "devtmpfs",
        &in_root("/dev"),
        "devtmpfs",
        MountFlags::NOSUID,
        "mode=0755",
    )?;
    mount_fs(
        "devpts",
        &in_root("/dev/pts"),
        "devpts",
        MountFlags::NOSUID | MountFlags::NOEXEC,
        "newinstance,ptmxmode=0666,mode=0620",
    )?;
    // Point /dev/ptmx at this devpts instance.
    mount_bind(in_root("/dev/pts/ptmx"), in_root("/dev/ptmx")).context("bind /dev/ptmx")?;
    // The links udev or a container runtime would make; devtmpfs has none.
    // Shells need /dev/fd for process substitution (`<(...)`), which image
    // entrypoints use (the official Postgres one does).
    for (link, target) in [
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
    ] {
        let p = in_root(link);
        if fs::symlink_metadata(&p).is_err() {
            std::os::unix::fs::symlink(target, &p).with_context(|| format!("linking {link}"))?;
        }
    }
    mount_fs(
        "shm",
        &in_root("/dev/shm"),
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        "mode=1777",
    )?;
    mount_fs(
        "tmpfs",
        &in_root("/run"),
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        "mode=0755",
    )?;
    // The unified cgroup hierarchy: container engines in the guest need it,
    // and tools read limits from it. Not fatal if the kernel lacks it.
    if let Err(e) = mount_fs(
        "cgroup2",
        &in_root("/sys/fs/cgroup"),
        "cgroup2",
        nosuid,
        "nsdelegate",
    ) {
        log!("cgroup2 not mounted: {e:#}");
    }
    Ok(())
}

/// Replace a path in the new root, removing a symlink first (e.g. a
/// `resolv.conf` pointing into `/run/systemd`).
fn write_file(path: &str, content: &str) -> Result<()> {
    let p = in_root(path);
    if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
        fs::remove_file(&p)?;
    }
    fs::write(&p, content).with_context(|| format!("writing {path}"))?;
    // Images sometimes ship these files with odd modes (e.g. 0700), which
    // breaks name resolution for non-root users. They are world-readable.
    fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o644))
        .with_context(|| format!("chmod {path}"))
}

fn write_etc(config: &GuestConfig) -> Result<()> {
    mkdir(in_root("/etc"))?;
    write_file("/etc/hostname", &format!("{}\n", config.hostname))?;

    let mut resolv = String::new();
    for ns in &config.nameservers {
        resolv.push_str(&format!("nameserver {ns}\n"));
    }
    if !config.search.is_empty() {
        resolv.push_str(&format!("search {}\n", config.search.join(" ")));
    }
    write_file("/etc/resolv.conf", &resolv)?;

    let mut hosts = "127.0.0.1\tlocalhost\n::1\tlocalhost\n".to_string();
    if let Some(iface) = config.interfaces.first() {
        hosts.push_str(&format!("{}\t{}\n", iface.address, config.hostname));
    }
    for (ip, name) in &config.hosts {
        hosts.push_str(&format!("{ip}\t{name}\n"));
    }
    write_file("/etc/hosts", &hosts)
}

fn switch_root() -> Result<()> {
    rustix::process::chdir(NEW_ROOT).context("chdir new root")?;
    mount_move(".", "/").context("moving new root to /")?;
    rustix::process::chroot(".").context("chroot")?;
    rustix::process::chdir("/").context("chdir /")?;
    Ok(())
}
