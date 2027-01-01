//! Saved VMs: what [`Api::snapshot`](crate::Api::snapshot) writes, made ready
//! to be brought back as another VM.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::{Hotplug, VmSpec};

const CONFIG: &str = "config.json";
const STATE: &str = "state.json";
const MEMORY: &str = "memory-ranges";

/// The files a saved VM consists of.
pub const FILES: [&str; 3] = [CONFIG, STATE, MEMORY];

/// A VM about to be brought back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub multi_queue: bool,
    /// In the order of the spec's networks.
    pub nets: Vec<SavedNet>,
    pub hotplug: Option<Hotplug>,
}

/// A network interface of a saved VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedNet {
    /// cloud-hypervisor's name for it.
    pub id: String,
    pub queue_pairs: u16,
}

/// Is `path` a file, and not a link to one? The VMM wrote what was saved, and
/// a link would have the daemon read, and give a VM, something else.
fn check_file(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("looking for {}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    Ok(())
}

/// Is everything in `saved` what it should be?
pub fn check(saved: &Path) -> Result<()> {
    FILES.iter().try_for_each(|f| check_file(&saved.join(f)))
}

/// What the files in a `dir` from [`prepare`] are links to.
pub(crate) fn linked(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut targets = Vec::new();
    for file in FILES {
        let path = dir.join(file);
        if std::fs::symlink_metadata(&path)?.is_symlink() {
            targets.push(std::fs::read_link(&path)?);
        }
    }
    Ok(targets)
}

/// Where the saved VM's disk with this serial is.
pub fn disk(saved: &Path, serial: &str) -> Result<PathBuf> {
    let config = read(saved)?;
    config["disks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|d| d["serial"] == serial)
        .and_then(|d| d["path"].as_str())
        .map(PathBuf::from)
        .with_context(|| format!("the saved VM has no disk `{serial}`"))
}

/// Make `dir` hold the VM in `saved`, to run as `spec`: with its TAPs, MACs,
/// sockets, outputs, and the paths of its disks, which go by their serials.
/// Everything else stays as the guest knows it.
pub fn prepare(saved: &Path, spec: &VmSpec, dir: &Path) -> Result<Prepared> {
    check(saved)?;
    let mut config = read(saved)?;
    let prepared = adapt(&mut config, &serde_json::to_value(spec.config()?)?)?;
    expect_fds(&mut config, &prepared.nets);
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join(CONFIG), serde_json::to_vec(&config)?)?;
    std::fs::copy(saved.join(STATE), dir.join(STATE))?;
    std::os::unix::fs::symlink(saved.join(MEMORY), dir.join(MEMORY))?;
    Ok(prepared)
}

/// Have it wait for the TAPs as file descriptors, rather than look for them
/// by name. In the file, only their number counts.
fn expect_fds(config: &mut Value, nets: &[SavedNet]) {
    let configs = config["net"].as_array_mut();
    for (config, net) in configs.into_iter().flatten().zip(nets) {
        config["tap"] = Value::Null;
        config["fds"] = json!(vec![-1; usize::from(net.queue_pairs)]);
    }
}

fn read(saved: &Path) -> Result<Value> {
    let path = saved.join(CONFIG);
    let text = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&text).with_context(|| format!("decoding {}", path.display()))
}

fn adapt(config: &mut Value, new: &Value) -> Result<Prepared> {
    let none = Vec::new();
    let new_disks = new["disks"].as_array().unwrap_or(&none);
    let disks = config["disks"].as_array_mut().context("no disks")?;
    if disks.len() != new_disks.len() {
        bail!("{} disks instead of {}", new_disks.len(), disks.len());
    }
    for disk in disks {
        let same = new_disks.iter().find(|n| n["serial"] == disk["serial"]);
        let same = same.with_context(|| format!("no disk for {}", disk["serial"]))?;
        disk["path"] = same["path"].clone();
    }

    let new_nets = new["net"].as_array().unwrap_or(&none);
    let mut multi_queue = false;
    let mut saved_nets = Vec::new();
    // Without any, the field is null or not there.
    let mut no_nets = Vec::new();
    let nets = config["net"].as_array_mut().unwrap_or(&mut no_nets);
    if nets.len() != new_nets.len() {
        bail!("{} networks instead of {}", new_nets.len(), nets.len());
    }
    for (net, new) in nets.iter_mut().zip(new_nets) {
        net["tap"] = new["tap"].clone();
        net["mac"] = new["mac"].clone();
        let queues = net["num_queues"].as_u64().unwrap_or(2);
        multi_queue |= queues > 2;
        saved_nets.push(SavedNet {
            id: net["id"].as_str().unwrap_or_default().to_owned(),
            queue_pairs: u16::try_from(queues / 2).context("too many queues")?,
        });
    }

    if !config["vsock"].is_null() {
        config["vsock"]["socket"] = new["vsock"]["socket"].clone();
    }
    for field in ["payload", "serial", "console", "landlock_rules"] {
        config[field] = new[field].clone();
    }
    if !new["platform"].is_null() {
        config["platform"]["system_serial_number"] =
            new["platform"]["system_serial_number"].clone();
    }
    // Never optional, whatever the file says.
    config["landlock_enable"] = json!(true);

    let memory = &config["memory"];
    let hotplug = memory["hotplug_size"].as_u64().and_then(|more| {
        Some(Hotplug {
            max_cpus: u32::try_from(config["cpus"]["max_vcpus"].as_u64()?).ok()?,
            max_memory_mib: (memory["size"].as_u64()? + more) >> 20,
        })
    });
    Ok(Prepared {
        multi_queue,
        nets: saved_nets,
        hotplug,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved() -> Value {
        json!({
            "cpus": {"boot_vcpus": 2, "max_vcpus": 8},
            "memory": {"size": 512u64 << 20, "hotplug_size": 1024u64 << 20},
            "payload": {"kernel": "/old/kernel"},
            "disks": [
                {"id": "_disk0", "serial": "root", "path": "/img", "num_queues": 2},
                {"id": "_disk1", "serial": "scratch", "path": "/old/scratch"},
            ],
            "net": [{"id": "_net2", "tap": "old", "mac": "02:00:00:00:00:01", "num_queues": 4}],
            "vsock": {"cid": 3, "socket": "/old/vsock"},
            "serial": {"mode": "File", "file": "/old/serial"},
            "platform": {"num_pci_segments": 1, "system_serial_number": "ownlab:p/old"},
            "landlock_enable": false,
            "landlock_rules": [{"path": "/old", "access": "rw"}],
        })
    }

    fn new() -> Value {
        json!({
            "payload": {"kernel": "/new/kernel"},
            // In another order.
            "disks": [
                {"serial": "scratch", "path": "/new/scratch"},
                {"serial": "root", "path": "/img"},
            ],
            "net": [{"tap": "new", "mac": "02:00:00:00:00:02", "num_queues": 2}],
            "vsock": {"cid": 9, "socket": "/new/vsock"},
            "serial": {"mode": "File", "file": "/new/serial"},
            "console": {"mode": "Off"},
            "platform": {"system_serial_number": "ownlab:p/new"},
            "landlock_rules": [{"path": "/new", "access": "rw"}],
        })
    }

    #[test]
    fn a_saved_vm_gets_new_paths_and_keeps_its_hardware() {
        let mut c = saved();
        let prepared = adapt(&mut c, &new()).unwrap();
        assert_eq!(
            prepared,
            Prepared {
                multi_queue: true,
                nets: vec![SavedNet {
                    id: "_net2".into(),
                    queue_pairs: 2,
                }],
                hotplug: Some(Hotplug {
                    max_cpus: 8,
                    max_memory_mib: 1536
                })
            }
        );
        assert!(!c.to_string().contains("old"), "{c}");
        assert_eq!(c["disks"][0]["path"], "/img");
        assert_eq!(c["disks"][1]["path"], "/new/scratch");
        assert_eq!(c["disks"][1]["id"], "_disk1");
        assert_eq!(c["net"][0]["id"], "_net2");
        assert_eq!(c["net"][0]["num_queues"], 4);
        // The guest knows its CID.
        assert_eq!(c["vsock"]["cid"], 3);
        assert_eq!(c["landlock_enable"], true);
        expect_fds(&mut c, &prepared.nets);
        assert_eq!(c["net"][0]["tap"], Value::Null);
        assert_eq!(c["net"][0]["fds"], json!([-1, -1]));
    }

    #[test]
    fn a_link_among_the_saved_files_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        for file in FILES {
            std::fs::write(dir.path().join(file), "{}").unwrap();
        }
        check(dir.path()).unwrap();
        let memory = dir.path().join(MEMORY);
        std::fs::remove_file(&memory).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &memory).unwrap();
        assert!(check(dir.path()).is_err());
        assert_eq!(linked(dir.path()).unwrap(), [Path::new("/etc/passwd")]);
    }

    #[test]
    fn a_vm_with_other_devices_is_refused() {
        let mut other = new();
        other["disks"][0]["serial"] = json!("data");
        assert!(adapt(&mut saved(), &other).is_err());
        let mut fewer = new();
        fewer["net"] = json!([]);
        assert!(adapt(&mut saved(), &fewer).is_err());
    }

    /// What the model in `proofs/Ownlab/Vmm.lean` calls a spec.
    fn spec(line: &str) -> VmSpec {
        use crate::{Boot, DiskSpec, IoLimits, NetSpec, Output};
        let l: Vec<&str> = line.split(' ').collect();
        let list = |s: &str| -> Vec<String> {
            let all = s.split(',').filter(|s| *s != "none");
            all.map(ToOwned::to_owned).collect()
        };
        let pairs = |s: &str| -> Vec<(String, String)> {
            let all = list(s).into_iter();
            all.map(|p| {
                let (a, b) = p.split_once('=').unwrap();
                (a.to_owned(), b.to_owned())
            })
            .collect()
        };
        let given = |s: &'static str| move |v: &&str| *v != s;
        VmSpec {
            cpus: l[0].parse().unwrap(),
            memory_mib: l[1].parse().unwrap(),
            hotplug: l[2].split_once(':').map(|(cpus, memory)| Hotplug {
                max_cpus: cpus.parse().unwrap(),
                max_memory_mib: memory.parse().unwrap(),
            }),
            boot: Boot::Kernel {
                kernel: l[3].into(),
                initramfs: l[3].into(),
                cmdline: String::new(),
            },
            disks: pairs(l[4])
                .into_iter()
                .map(|(serial, path)| DiskSpec {
                    path: path.into(),
                    readonly: false,
                    serial: Some(serial),
                    image_type: "raw".into(),
                    direct: false,
                })
                .collect(),
            nets: pairs(l[5])
                .into_iter()
                .map(|(tap, mac)| NetSpec { tap, mac })
                .collect(),
            vsock: l[6]
                .split_once(':')
                .map(|(cid, socket)| (cid.parse().unwrap(), socket.into())),
            serial: Output::File(l[7].into()),
            console: Output::File(l[8].into()),
            extra_read_paths: list(l[9]).into_iter().map(PathBuf::from).collect(),
            snapshot_dir: Some(l[10]).filter(given("-")).map(PathBuf::from),
            api_socket: "/api".into(),
            platform_serial: None,
            event_monitor: None,
            watchdog: false,
            limits: IoLimits::default(),
        }
    }

    fn text(c: &Value) -> String {
        let s = |v: &Value| v.as_str().map_or(v.to_string(), ToOwned::to_owned);
        let list = |v: &Value, fields: &[&str]| -> String {
            let one = |v: &Value| {
                fields
                    .iter()
                    .map(|f| s(&v[f]))
                    .collect::<Vec<_>>()
                    .join("=")
            };
            let all: Vec<String> = v.as_array().into_iter().flatten().map(one).collect();
            if all.is_empty() {
                "none".into()
            } else {
                all.join(",")
            }
        };
        let mib = |v: &Value| v.as_u64().unwrap_or_default() >> 20;
        let vsock = match &c["vsock"] {
            Value::Null => "-".to_owned(),
            v => format!("{}:{}", v["cid"], s(&v["socket"])),
        };
        let nets = c["net"].as_array().into_iter().flatten();
        let several = nets.filter(|n| n["num_queues"].as_u64() > Some(2)).count() > 0;
        [
            s(&c["cpus"]["boot_vcpus"]),
            s(&c["cpus"]["max_vcpus"]),
            mib(&c["memory"]["size"]).to_string(),
            mib(&c["memory"]["hotplug_size"]).to_string(),
            s(&c["payload"]["kernel"]),
            list(&c["disks"], &["serial", "path", "num_queues"]),
            list(&c["net"], &["tap", "mac", "num_queues"]),
            vsock,
            s(&c["serial"]["file"]),
            s(&c["console"]["file"]),
            list(&c["landlock_rules"], &["path", "access"]),
            s(&c["landlock_enable"]),
            several.to_string(),
        ]
        .join(" ")
    }

    /// The model is `proofs/Ownlab/Vmm.lean`.
    #[test]
    fn configurations_are_as_the_model_says() {
        let cases = include_str!("../testdata/configs.txt").split("case ");
        for case in cases.skip(1) {
            let l: Vec<&str> = case.lines().skip(1).collect();
            let old = spec(l[0]);
            let mut config = serde_json::to_value(old.config().unwrap()).unwrap();
            assert_eq!(text(&config), l[2], "case {case}");
            let new = serde_json::to_value(spec(l[1]).config().unwrap()).unwrap();
            let prepared = adapt(&mut config, &new);
            let got = prepared.as_ref().map_or("-".into(), |_| text(&config));
            assert_eq!(got, l[3], "case {case}");
            let Ok(prepared) = prepared else { continue };
            // What the TAPs are made for, and what it can be resized to.
            let queues = crate::queue_pairs(old.cpus) > 1 && !old.nets.is_empty();
            assert_eq!(prepared.multi_queue, queues, "case {case}");
            let room = config["memory"]["hotplug_size"]
                .as_u64()
                .unwrap_or_default()
                >> 20;
            let hotplug = old.hotplug.filter(|_| room > 0).map(|h| Hotplug {
                max_cpus: h.max_cpus.max(old.cpus),
                max_memory_mib: old.memory_mib + room,
            });
            assert_eq!(prepared.hotplug, hotplug, "case {case}");
        }
    }
}
