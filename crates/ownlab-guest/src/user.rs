//! Resolving the image's `User` (`uid[:gid]` or `name[:group]`).

use std::os::unix::process::CommandExt;
use std::process::Command;

use anyhow::{Context, Result, bail};

/// Resolve `spec` against `/etc/passwd` and `/etc/group` of the (already
/// switched-to) root filesystem.
pub fn resolve(spec: &str) -> Result<(u32, u32)> {
    if spec.is_empty() {
        return Ok((0, 0));
    }
    let (user, group) = match spec.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (spec, None),
    };

    let (uid, primary_gid) = match user.parse::<u32>() {
        Ok(uid) => (uid, lookup_passwd_by_uid(uid).unwrap_or(uid)),
        Err(_) => lookup_passwd_by_name(user)
            .with_context(|| format!("user `{user}` not found in /etc/passwd"))?,
    };
    let gid = match group {
        None => primary_gid,
        Some(g) => match g.parse::<u32>() {
            Ok(gid) => gid,
            Err(_) => lookup_group(g).with_context(|| format!("group `{g}` not found"))?,
        },
    };
    Ok((uid, gid))
}

/// Set uid/gid on a command (no-op for root).
pub fn apply(cmd: &mut Command, uid: u32, gid: u32) {
    if uid != 0 || gid != 0 {
        cmd.uid(uid).gid(gid);
    }
}

/// The home directory of `uid` per `/etc/passwd`, or `/` (as Docker does).
pub fn home(uid: u32) -> String {
    passwd_entries()
        .into_iter()
        .find(|f| f.len() >= 6 && f[2].parse() == Ok(uid))
        .map_or_else(|| "/".to_owned(), |f| f[5].clone())
}

fn passwd_entries() -> Vec<Vec<String>> {
    std::fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .map(|l| l.split(':').map(str::to_owned).collect())
        .collect()
}

fn lookup_passwd_by_name(name: &str) -> Result<(u32, u32)> {
    for f in passwd_entries() {
        if f.len() >= 4 && f[0] == name {
            return Ok((f[2].parse()?, f[3].parse()?));
        }
    }
    bail!("no such user")
}

fn lookup_passwd_by_uid(uid: u32) -> Option<u32> {
    passwd_entries()
        .into_iter()
        .find(|f| f.len() >= 4 && f[2].parse() == Ok(uid))
        .and_then(|f| f[3].parse().ok())
}

fn lookup_group(name: &str) -> Option<u32> {
    std::fs::read_to_string("/etc/group")
        .ok()?
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.len() >= 3 && f[0] == name)
        .and_then(|f| f[2].parse().ok())
}
