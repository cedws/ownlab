//! Building the guest initramfs.
//!
//! Contents:
//!
//! ```text
//! /init                      the ownlab binary (runs as guest init when PID 1)
//! /dev/console               so the kernel can give init stdio
//! /lib/modules/*.ko[.xz]     modules for erofs, overlay, vsock, ... (+ deps)
//! /lib/modules/order         load order
//! <shared libraries>         at their original absolute paths, if the binary
//!                            is dynamically linked
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Modules the guest init needs or uses. Missing modules are assumed built
/// in (or simply unavailable, for the optional ones).
pub const GUEST_MODULES: &[&str] = &[
    "erofs",
    "overlay",
    "vmw_vsock_virtio_transport",
    // Optional: freed memory goes back to the host (free page reporting).
    "virtio_balloon",
    // Optional: memory can be added by a live resize.
    "virtio_mem",
    // Optional: kernel panics are reported to the VMM.
    "pvpanic_pci",
];

/// Modules container engines (Docker, Podman) running inside a guest need:
/// bridges and veth pairs for their networks, and netfilter (nftables and
/// iptables, NAT, conntrack, ipset) for port publishing and isolation.
/// Loaded only by guests of workloads with `nested_containers`.
pub const NESTED_CONTAINER_MODULES: &[&str] = &[
    "bridge",
    "br_netfilter",
    "veth",
    "dummy",
    "nf_conntrack",
    "nf_nat",
    "nf_tables",
    "nft_compat",
    "nft_chain_nat",
    "nft_ct",
    "nft_masq",
    "nft_nat",
    "nft_redir",
    "nft_reject_inet",
    "nft_fib_inet",
    "ip_tables",
    "iptable_filter",
    "iptable_nat",
    "iptable_mangle",
    "iptable_raw",
    "ip6_tables",
    "ip6table_filter",
    "ip6table_nat",
    "ip6table_mangle",
    "ip6table_raw",
    "ipt_REJECT",
    "ip6t_REJECT",
    "xt_addrtype",
    "xt_conntrack",
    "xt_MASQUERADE",
    "xt_nat",
    "xt_mark",
    "xt_comment",
    "xt_multiport",
    "xt_CHECKSUM",
    "xt_set",
    "xt_tcpudp",
    "xt_state",
    "xt_physdev",
    "xt_REDIRECT",
    "xt_limit",
    "xt_owner",
    "xt_pkttype",
    "xt_statistic",
    "xt_policy",
    "xt_connmark",
    "ip_set",
    "ip_set_hash_net",
    "ip_set_hash_ip",
    "nf_conntrack_netlink",
    "nft_limit",
    "nft_fib_ipv4",
    "nft_fib_ipv6",
    // Encrypted overlay networks; Docker warns at startup without them.
    "xfrm_user",
    // fuse-overlayfs storage (rootless engines, Podman's stock images).
    "fuse",
    // Network drivers compose files ask for, and VPN containers' tun.
    "macvlan",
    "ipvlan",
    "tun",
];

/// Build an initramfs at `out`.
pub fn build(out: &Path, init: &Path, modules_dir: Option<&Path>) -> Result<()> {
    let mut w = Newc::new(std::io::BufWriter::new(
        std::fs::File::create(out).with_context(|| format!("creating {}", out.display()))?,
    ));

    w.dir("dev")?;
    w.char_device("dev/console", 5, 1)?;
    for d in ["proc", "sys", "mnt", "lib", "lib/modules"] {
        w.dir(d)?;
    }

    let init_data = std::fs::read(init).with_context(|| format!("reading {}", init.display()))?;
    w.file("init", 0o755, &init_data)?;

    // Shared libraries the init binary needs, at their absolute paths.
    let mut dirs_done = BTreeSet::new();
    let libs = match ldd(init) {
        Some(libs) => libs,
        None if std::fs::canonicalize(init)? == std::fs::read_link("/proc/self/exe")? => {
            mapped_libraries()?
        }
        None => anyhow::bail!(
            "cannot determine shared libraries of {} (is ldd installed?)",
            init.display()
        ),
    };
    for lib in libs {
        let rel = lib.strip_prefix("/").unwrap_or(&lib);
        for anc in rel
            .ancestors()
            .skip(1)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            if !anc.as_os_str().is_empty() && dirs_done.insert(anc.to_path_buf()) {
                w.dir(&anc.to_string_lossy())?;
            }
        }
        let data = std::fs::read(&lib)?;
        w.file(&rel.to_string_lossy(), 0o755, &data)?;
    }

    // `order` lists the modules every guest loads; `nested-order` the
    // additional ones for nested containers.
    let mut written = BTreeSet::new();
    for (list, order_file) in [
        (GUEST_MODULES, "order"),
        (NESTED_CONTAINER_MODULES, "nested-order"),
    ] {
        let mut order = String::new();
        if let Some(dir) = modules_dir {
            for rel in resolve_modules(dir, list)? {
                let file_name = Path::new(&rel)
                    .file_name()
                    .expect("module file name")
                    .to_string_lossy()
                    .into_owned();
                if !written.insert(file_name.clone()) {
                    continue;
                }
                let data = std::fs::read(dir.join(&rel))?;
                w.file(&format!("lib/modules/{file_name}"), 0o644, &data)?;
                order.push_str(&file_name);
                order.push('\n');
            }
        }
        w.file(
            &format!("lib/modules/{order_file}"),
            0o644,
            order.as_bytes(),
        )?;
    }

    w.finish()?;
    Ok(())
}

/// Libraries reported by `ldd`, or `None` if it isn't available. A static
/// binary yields an empty set.
fn ldd(binary: &Path) -> Option<BTreeSet<PathBuf>> {
    let out = std::process::Command::new("ldd")
        .arg(binary)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        // "not a dynamic executable"
        return (text.contains("not a dynamic")
            || String::from_utf8_lossy(&out.stderr).contains("not a dynamic"))
        .then(BTreeSet::new);
    }
    Some(
        text.lines()
            .filter_map(|l| {
                // "libc.so.6 => /nix/.../libc.so.6 (0x...)" or "/lib/ld-linux.so (0x...)"
                let path = l.split("=>").last()?.split_whitespace().next()?;
                path.starts_with('/').then(|| PathBuf::from(path))
            })
            .collect(),
    )
}

/// Shared objects mapped into this process (including the dynamic loader).
fn mapped_libraries() -> Result<BTreeSet<PathBuf>> {
    let maps = std::fs::read_to_string("/proc/self/maps")?;
    let exe = std::fs::read_link("/proc/self/exe")?;
    Ok(maps
        .lines()
        .filter_map(|l| l.split_whitespace().nth(5))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p != &exe)
        .filter(|p| {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            name.contains(".so")
        })
        .collect())
}

/// Resolve `wanted` module names (and their dependencies) to paths relative
/// to `dir`, dependencies first.
pub fn resolve_modules(dir: &Path, wanted: &[&str]) -> Result<Vec<String>> {
    let deps_txt = std::fs::read_to_string(dir.join("modules.dep"))
        .with_context(|| format!("reading {}/modules.dep", dir.display()))?;
    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for line in deps_txt.lines() {
        let Some((module, rest)) = line.split_once(':') else {
            continue;
        };
        deps.insert(
            module.to_owned(),
            rest.split_whitespace().map(str::to_owned).collect(),
        );
        by_name.insert(module_name(module), module.to_owned());
    }

    let mut ordered = Vec::new();
    let mut seen = BTreeSet::new();
    fn visit(
        m: &str,
        deps: &BTreeMap<String, Vec<String>>,
        seen: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) {
        if !seen.insert(m.to_owned()) {
            return;
        }
        for d in deps.get(m).into_iter().flatten() {
            visit(d, deps, seen, out);
        }
        out.push(m.to_owned());
    }
    for name in wanted {
        if let Some(path) = by_name.get(*name) {
            visit(path, &deps, &mut seen, &mut ordered);
        }
    }
    Ok(ordered)
}

/// `kernel/fs/erofs/erofs.ko.xz` -> `erofs`
fn module_name(path: &str) -> String {
    let file = path.rsplit('/').next().unwrap_or(path);
    file.split(".ko").next().unwrap_or(file).replace('-', "_")
}

/// Minimal writer for the `newc` cpio format used by Linux initramfs.
struct Newc<W: Write> {
    out: W,
    ino: u32,
    written: u64,
}

impl<W: Write> Newc<W> {
    fn new(out: W) -> Self {
        Self {
            out,
            ino: 1,
            written: 0,
        }
    }

    fn write(&mut self, data: &[u8]) -> Result<()> {
        self.out.write_all(data)?;
        self.written += data.len() as u64;
        Ok(())
    }

    fn pad4(&mut self) -> Result<()> {
        let pad = (4 - (self.written % 4)) % 4;
        let pad = usize::try_from(pad).expect("pad < 4");
        self.write(&[0u8; 3][..pad])
    }

    fn entry(&mut self, name: &str, mode: u32, data: &[u8], rdev: (u32, u32)) -> Result<()> {
        let namesize = u32::try_from(name.len() + 1)?;
        let filesize = u32::try_from(data.len()).context("file too large for cpio")?;
        let nlink = if mode & 0o170_000 == 0o040_000 { 2 } else { 1 };
        let header = format!(
            "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
            self.ino, mode, 0, 0, nlink, 0, filesize, 0, 0, rdev.0, rdev.1, namesize, 0
        );
        self.ino += 1;
        self.write(header.as_bytes())?;
        self.write(name.as_bytes())?;
        self.write(&[0])?;
        self.pad4()?;
        self.write(data)?;
        self.pad4()
    }

    fn dir(&mut self, name: &str) -> Result<()> {
        self.entry(name, 0o040_755, &[], (0, 0))
    }

    fn file(&mut self, name: &str, perm: u32, data: &[u8]) -> Result<()> {
        self.entry(name, 0o100_000 | perm, data, (0, 0))
    }

    fn char_device(&mut self, name: &str, major: u32, minor: u32) -> Result<()> {
        self.entry(name, 0o020_600, &[], (major, minor))
    }

    fn finish(mut self) -> Result<()> {
        self.entry("TRAILER!!!", 0, &[], (0, 0))?;
        self.out.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_module_dependencies_in_order() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("modules.dep"),
            "kernel/fs/erofs/erofs.ko.xz:\n\
             kernel/net/vmw_vsock/vsock.ko.xz:\n\
             kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.xz: kernel/net/vmw_vsock/vsock.ko.xz\n\
             kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko.xz: kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.xz kernel/net/vmw_vsock/vsock.ko.xz\n",
        )
        .unwrap();
        let mods = resolve_modules(dir.path(), GUEST_MODULES).unwrap();
        assert_eq!(
            mods,
            [
                "kernel/fs/erofs/erofs.ko.xz",
                "kernel/net/vmw_vsock/vsock.ko.xz",
                "kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.xz",
                "kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko.xz",
            ]
        );
    }

    /// The model is `proofs/Ownlab/Modules.lean`.
    #[test]
    fn modules_are_ordered_as_the_model_says() {
        for line in include_str!("../testdata/modules.txt").lines().skip(2) {
            let (case, want) = line.split_once(" = ").unwrap();
            let (deps, wanted) = case.split_once(' ').unwrap();
            let path = |m: &str| format!("kernel/{m}.ko.xz");
            let lines = deps.split(',').map(|d| {
                let (m, on) = d.split_once('>').unwrap();
                let on = on.split('+').filter(|d| !d.is_empty());
                let on: Vec<String> = on.map(path).collect();
                format!("{}: {}", path(m), on.join(" "))
            });
            let text = lines.collect::<Vec<_>>().join("\n");
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("modules.dep"), text).unwrap();
            let wanted: Vec<&str> = wanted.split(',').collect();
            let want: Vec<String> = want.split(',').map(path).collect();
            assert_eq!(
                resolve_modules(dir.path(), &wanted).unwrap(),
                want,
                "{line}"
            );
        }
    }
}
