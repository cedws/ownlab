//! Resolving the image's `User` (`uid[:gid]` or `name[:group]`).

use std::os::unix::process::CommandExt;
use std::process::Command;

use anyhow::{Context, Result};

/// Resolve `spec` against `/etc/passwd` and `/etc/group` of the (already
/// switched-to) root filesystem.
pub fn resolve(spec: &str) -> Result<(u32, u32)> {
    find(spec, &read("/etc/passwd"), &read("/etc/group"))
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// The model is `proofs/Ownlab/Guest.lean`.
fn find(spec: &str, passwd: &str, group: &str) -> Result<(u32, u32)> {
    if spec.is_empty() {
        return Ok((0, 0));
    }
    let (user, named) = match spec.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (spec, None),
    };
    let users = entries(passwd);
    let (uid, primary_gid) = if let Ok(uid) = user.parse::<u32>() {
        // One that the image doesn't know is in root's group, as Docker has
        // it: images give that group what an arbitrary user needs.
        let known = users
            .iter()
            .find(|f| f.len() >= 4 && f[2].parse() == Ok(uid));
        (uid, known.and_then(|f| f[3].parse().ok()).unwrap_or(0))
    } else {
        let known = users.iter().find(|f| f.len() >= 4 && f[0] == user);
        let f = known.with_context(|| format!("user `{user}` not found in /etc/passwd"))?;
        (f[2].parse()?, f[3].parse()?)
    };
    let gid = match named.map(|g| (g, g.parse::<u32>())) {
        None => primary_gid,
        Some((_, Ok(gid))) => gid,
        Some((g, Err(_))) => entries(group)
            .iter()
            .find(|f| f.len() >= 3 && f[0] == g)
            .and_then(|f| f[2].parse().ok())
            .with_context(|| format!("group `{g}` not found"))?,
    };
    Ok((uid, gid))
}

/// The lines of `/etc/passwd` or `/etc/group`, taken apart.
fn entries(text: &str) -> Vec<Vec<&str>> {
    text.lines().map(|l| l.split(':').collect()).collect()
}

/// Set uid/gid on a command (no-op for root).
pub fn apply(cmd: &mut Command, uid: u32, gid: u32) {
    if uid != 0 || gid != 0 {
        cmd.uid(uid).gid(gid);
    }
}

/// The home directory of `uid` per `/etc/passwd`, or `/` (as Docker does).
pub fn home(uid: u32) -> String {
    entries(&read("/etc/passwd"))
        .into_iter()
        .find(|f| f.len() >= 6 && f[2].parse() == Ok(uid))
        .map_or_else(|| "/".to_owned(), |f| f[5].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_are_found_as_the_model_says() {
        for line in include_str!("../testdata/users.txt").lines().skip(2) {
            let (case, want) = line.split_once(" = ").unwrap();
            let f: Vec<&str> = case.split(' ').collect();
            let lines = |s: &str| s.replace(',', "\n").replace("none", "");
            let got = find(f[0], &lines(f[1]), &lines(f[2]));
            let got = got.map_or("unknown".to_owned(), |(u, g)| format!("{u}:{g}"));
            assert_eq!(got, want, "{line}");
        }
        assert_eq!(find("", "", "").unwrap(), (0, 0));
    }
}
