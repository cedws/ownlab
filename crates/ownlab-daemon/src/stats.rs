//! Resource usage of running instances, for `ownlab top`.
//!
//! CPU time and memory come from the cloud-hypervisor process in `/proc`
//! (a guest's vCPUs are threads of that process, and its resident memory is
//! the guest memory actually in use). Network and disk bytes come from
//! cloud-hypervisor's device counters.

use std::sync::Arc;

use ownlab_api::name::Name;
use ownlab_api::status::{InstanceState, InstanceStats};

use crate::daemon::Daemon;

/// `USER_HZ`: the unit of `/proc/<pid>/stat` times. It is 100 on every
/// Linux architecture.
const CLOCK_TICKS: f64 = 100.0;

/// (CPU seconds, RSS bytes) of a process.
fn proc_usage(pid: u32) -> Option<(f64, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name may contain spaces; fields resume after the last ')'.
    let rest = &stat[stat.rfind(')')? + 2..];
    let mut fields = rest.split_whitespace();
    // `rest` starts at field 3 (state); utime and stime are fields 14 and 15.
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    #[allow(clippy::cast_precision_loss)]
    let cpu = (utime + stime) as f64 / CLOCK_TICKS;

    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let rss_kib: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    Some((cpu, rss_kib * 1024))
}

/// Sum a counter over all devices of one type.
fn sum(counters: &serde_json::Value, device_type: &str, field: &str) -> u64 {
    counters
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter(|dev| dev.get("device_type").and_then(|t| t.as_str()) == Some(device_type))
        .filter_map(|dev| dev.get(field).and_then(serde_json::Value::as_u64))
        .sum()
}

/// Stats of running instances, optionally of one project only.
pub async fn collect(d: &Arc<Daemon>, project: Option<&Name>) -> Vec<InstanceStats> {
    let targets: Vec<_> = {
        let rt = d.rt();
        rt.instances
            .values()
            .filter(|i| i.live() && i.pid.is_some())
            .filter(|i| project.is_none_or(|p| *p == i.status.project))
            .map(|i| (i.status.clone(), i.pid))
            .collect()
    };
    let mut out = Vec::new();
    for (status, pid) in targets {
        let Some((cpu_seconds, rss)) = pid.and_then(proc_usage) else {
            continue;
        };
        let spec = d
            .store
            .load_project(&status.project)
            .ok()
            .and_then(|p| p.workloads.get(&status.workload).map(|w| w.spec.clone()));
        let api = ownlab_vmm::Api::new(d.cfg.instance_dir(&status.name).join("api.sock"));
        let counters = if status.state == InstanceState::Running {
            api.counters().await.unwrap_or_default()
        } else {
            serde_json::Value::Null
        };
        out.push(InstanceStats {
            project: status.project,
            workload: status.workload,
            instance: status.name,
            kind: status.kind,
            state: status.state,
            cpus: spec.as_ref().map_or(0, |s| s.cpus),
            memory: spec.as_ref().map_or(0, |s| s.memory.as_u64()),
            cpu_seconds,
            rss,
            // cloud-hypervisor counts from the device's side: "rx" is what
            // the device received from the host, i.e. traffic to the guest.
            net_rx: sum(&counters, "net", "rx_bytes"),
            net_tx: sum(&counters, "net", "tx_bytes"),
            disk_read: sum(&counters, "block", "read_bytes"),
            disk_write: sum(&counters, "block", "write_bytes"),
            restarts: status.restarts,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_counters_by_device_type() {
        let c = serde_json::json!({
            "_disk0": {"device_type": "block", "read_bytes": 100, "write_bytes": 5},
            "_disk1": {"device_type": "block", "read_bytes": 20, "write_bytes": 0},
            "_net2": {"device_type": "net", "rx_bytes": 7, "tx_bytes": 9},
        });
        assert_eq!(sum(&c, "block", "read_bytes"), 120);
        assert_eq!(sum(&c, "net", "tx_bytes"), 9);
        assert_eq!(sum(&serde_json::Value::Null, "net", "rx_bytes"), 0);
    }

    #[test]
    fn reads_own_process() {
        let (cpu, rss) = proc_usage(std::process::id()).expect("own /proc entry");
        assert!(cpu >= 0.0);
        assert!(rss > 0);
    }
}
