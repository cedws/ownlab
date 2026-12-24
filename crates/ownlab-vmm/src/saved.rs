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
    pub hotplug: Option<Hotplug>,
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
    let mut config = read(saved)?;
    let prepared = adapt(&mut config, &serde_json::to_value(spec.config()?)?)?;
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join(CONFIG), serde_json::to_vec(&config)?)?;
    std::fs::copy(saved.join(STATE), dir.join(STATE))?;
    std::os::unix::fs::symlink(saved.join(MEMORY), dir.join(MEMORY))?;
    Ok(prepared)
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
    // Without any, the field is null or not there.
    let mut no_nets = Vec::new();
    let nets = config["net"].as_array_mut().unwrap_or(&mut no_nets);
    if nets.len() != new_nets.len() {
        bail!("{} networks instead of {}", new_nets.len(), nets.len());
    }
    for (net, new) in nets.iter_mut().zip(new_nets) {
        net["tap"] = new["tap"].clone();
        net["mac"] = new["mac"].clone();
        multi_queue |= net["num_queues"].as_u64().unwrap_or_default() > 2;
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
}
