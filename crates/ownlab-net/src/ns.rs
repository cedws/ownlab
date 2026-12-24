//! Entering ownlab's private user + network + mount namespace.

use std::path::Path;

use anyhow::{Context, Result};
use rustix::mount::{MountPropagationFlags, mount_bind, mount_change};
use rustix::thread::UnshareFlags;

/// Unshare user, network, and mount namespaces, mapping the current user
/// to root inside. Must be called while the process is single-threaded
/// (before starting the async runtime).
///
/// `resolv_conf` replaces `/etc/resolv.conf` in the new mount namespace so
/// that the daemon's own lookups go to [`UPSTREAM_DNS_IP`](crate::UPSTREAM_DNS_IP),
/// which the uplink connects to the host's resolver.
///
/// With `follow_mounts`, what is mounted on the host later appears in the
/// namespace too (from mounts the host shares).
pub fn enter(resolv_conf: &Path, follow_mounts: bool) -> Result<()> {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();

    // SAFETY: called before any other thread exists, and FILES is not among
    // the flags, so no thread can observe an unshared fd table.
    unsafe {
        rustix::thread::unshare_unsafe(
            UnshareFlags::NEWUSER | UnshareFlags::NEWNET | UnshareFlags::NEWNS,
        )
    }
    .context("unshare(user|net|mnt) — are unprivileged user namespaces enabled?")?;

    std::fs::write("/proc/self/setgroups", "deny").context("writing setgroups")?;
    std::fs::write("/proc/self/uid_map", format!("0 {uid} 1")).context("writing uid_map")?;
    std::fs::write("/proc/self/gid_map", format!("0 {gid} 1")).context("writing gid_map")?;

    // Don't propagate our mounts back to the host.
    let propagation = if follow_mounts {
        MountPropagationFlags::DOWNSTREAM
    } else {
        MountPropagationFlags::PRIVATE
    };
    mount_change("/", propagation | MountPropagationFlags::REC).context("making mounts private")?;

    // /etc/resolv.conf is often a symlink; bind over its target.
    let target =
        std::fs::canonicalize("/etc/resolv.conf").unwrap_or_else(|_| "/etc/resolv.conf".into());
    mount_bind(resolv_conf, &target)
        .with_context(|| format!("bind-mounting resolv.conf over {}", target.display()))?;
    Ok(())
}
