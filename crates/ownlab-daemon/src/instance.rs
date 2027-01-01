//! The lifecycle of one instance: prepare, boot, supervise, stop, clean up.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use ownlab_api::api::RunStatus;
use ownlab_api::guest::{self, AgentRequest, GuestConfig, GuestInterface, GuestMount, Identity};
use ownlab_api::name::Name;
use ownlab_api::resource::{ConcurrencyPolicy, EnvValue, WorkloadKind, WorkloadSpec};
use ownlab_api::status::InstanceState;
use ownlab_vmm::{Boot, DiskSpec, Hotplug, IoLimits, NetSpec, Output, VmSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Child;

use crate::daemon::{Attachment, ConsoleHub, Daemon};
use crate::logfile::{FifoLog, tail};
use crate::snapshots::Start;
use crate::store::{Project, SavedVolume, WorkloadRecord};

const STOP_GRACE: Duration = Duration::from_secs(10);
const VM_STOP_GRACE: Duration = Duration::from_secs(60);

/// Kernel command line for container microVMs. The initramfs is unpacked
/// into ramfs: the default tmpfs is capped at half the guest's memory, which a
/// large init binary outgrows (the unpack fails and the guest dies) well
/// before memory runs out. No CMA area, which only takes memory from a guest
/// this small. Memory hot-plugged by a live resize is onlined automatically.
fn kernel_cmdline() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "console=ttyS0 reboot=k panic=-1 quiet rootfstype=ramfs cma=0 memhp_default_state=online"
    } else {
        "console=ttyAMA0 panic=-1 quiet rootfstype=ramfs cma=0"
    }
}

/// The least memory a container guest boots with, in MiB: enough for the
/// kernel and initramfs ([`set_container_memory_floor`]).
static CONTAINER_MEMORY_FLOOR: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(128);

/// Size the container memory floor for this kernel and initramfs. Booting
/// needs the kernel image, the initramfs twice (archive and unpacked) and
/// room for the kernel and init to run; with less, the guest dies before
/// printing anything.
pub fn set_container_memory_floor(kernel: &Path, initrd: &Path) {
    let size = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
    let mib = (size(kernel) + 2 * size(initrd)).div_ceil(1024 * 1024) + 64;
    let floor = mib.div_ceil(32).max(4) * 32;
    let before = CONTAINER_MEMORY_FLOOR.swap(floor, std::sync::atomic::Ordering::Relaxed);
    if before != floor {
        tracing::info!(
            "container guests get at least {floor} MiB of memory (for the kernel and initramfs)"
        );
    }
}

/// The guest kernel for containers: `kernel` from config.toml, or else the
/// pinned ownlab-kernel release (downloaded on first use). Sizes the
/// container memory floor for it.
pub async fn container_kernel(d: &Daemon) -> Result<PathBuf> {
    let kernel = match &d.cfg.settings.kernel {
        Some(kernel) => kernel.clone(),
        None => d
            .images
            .kernel()
            .await
            .context("fetching the guest kernel (or set `kernel` in config.toml)")?,
    };
    if let Some(initrd) = &d.initrd {
        set_container_memory_floor(&kernel, initrd);
    }
    Ok(kernel)
}

/// Memory to boot the workload with, in MiB: what it asked for, but at
/// least enough to boot.
fn memory_mib(spec: &WorkloadSpec) -> u64 {
    let floor = match spec.kind {
        WorkloadKind::Container => {
            CONTAINER_MEMORY_FLOOR.load(std::sync::atomic::Ordering::Relaxed)
        }
        WorkloadKind::Vm => 128,
    };
    (spec.memory.as_u64() / (1024 * 1024)).max(floor)
}

/// Room to resize instances live: up to the host's CPUs and memory. Only on
/// `x86_64`, where cloud-hypervisor supports CPU and virtio-mem hotplug.
fn hotplug_room(spec: &WorkloadSpec) -> Option<Hotplug> {
    if !cfg!(target_arch = "x86_64") {
        return None;
    }
    let host_cpus = std::thread::available_parallelism()
        .map_or(1, |n| u32::try_from(n.get()).unwrap_or(u32::MAX));
    let host_memory_mib = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|m| {
            m.lines()
                .find_map(|l| l.strip_prefix("MemTotal:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        })
        .map_or(0, |kib| kib / 1024);
    Some(Hotplug {
        max_cpus: host_cpus.max(spec.cpus),
        max_memory_mib: host_memory_mib.max(memory_mib(spec)),
    })
}

/// How the wait for a running instance ended.
enum Ended {
    Exited(ExitStatus),
    StopRequested,
    TimedOut,
    /// The guest crashed, as cloud-hypervisor reported.
    Crashed,
}

/// Everything the task needs, captured when it starts.
struct Plan {
    project: Name,
    name: String,
    spec: WorkloadSpec,
    nets: Vec<Attachment>,
    cid: u32,
    slot: Option<u32>,
    generation: u64,
    dir: PathBuf,
    log_dir: PathBuf,
    stop: Arc<tokio::sync::Notify>,
    record: WorkloadRecord,
}

/// What an instance runs, once everything it needs is there.
struct Prepared {
    vm: VmSpec,
    image_digest: Option<String>,
    /// Go on from a snapshot's memory rather than boot.
    memory: Option<Memory>,
}

struct Memory {
    /// The saved VM, made ready to be this instance.
    dir: PathBuf,
    saved: ownlab_vmm::saved::Prepared,
    /// Who the guest is to be told it is, if it can be told.
    identity: Option<Identity>,
}

/// Run an instance to completion. Spawned by the reconciler/scheduler.
pub async fn run(d: Arc<Daemon>, project: Name, name: String, record: WorkloadRecord) {
    let Some(plan) = ({
        let rt = d.rt();
        rt.instances.get(&name).map(|i| Plan {
            project: project.clone(),
            name: name.clone(),
            spec: record.spec.clone(),
            nets: i.nets.clone(),
            cid: i.cid,
            slot: i.slot,
            generation: i.generation,
            dir: d.cfg.instance_dir(&name),
            log_dir: d
                .cfg
                .log_dir(project.as_str(), record.spec.name.as_str(), &name),
            stop: i.stop.clone(),
            record: record.clone(),
        })
    }) else {
        return;
    };

    let _ = tokio::fs::create_dir_all(&plan.log_dir).await;
    let result = boot_and_wait(&d, &plan).await;

    // Release resources.
    for a in &plan.nets {
        d.links.delete_tap(&a.tap).await;
    }
    let _ = tokio::fs::remove_dir_all(&plan.dir).await;
    let _ = tokio::fs::remove_dir_all(d.cfg.snapshot_staging_dir(&plan.name)).await;
    let _ = tokio::fs::remove_file(d.cfg.scratch_dir().join(format!("{}.ext4", plan.name))).await;

    let (exit_code, error) = match result {
        // The guest init itself failed; its reason is on the serial console.
        Ok(Some(code))
            if code == guest::INIT_FAILED && plan.spec.kind == WorkloadKind::Container =>
        {
            match guest_fatal(&plan).await {
                Some(reason) => {
                    let e = anyhow::anyhow!("guest init failed: {reason}");
                    tracing::warn!(instance = %plan.name, "instance failed: {e:#}");
                    append_log(
                        &plan.log_dir.join("console.log"),
                        &format!("ownlab: error: {e:#}\n"),
                    )
                    .await;
                    (Some(code), Some(e))
                }
                None => (Some(code), None),
            }
        }
        Ok(code) => (code, None),
        Err(e) => {
            tracing::warn!(instance = %plan.name, "instance failed: {e:#}");
            append_log(
                &plan.log_dir.join("console.log"),
                &format!("\nownlab: error: {e:#}\n"),
            )
            .await;
            (None, Some(e))
        }
    };

    let run_update = {
        let mut rt = d.rt();
        rt.s3_sessions.retain(|_, s| s.instance != plan.name);
        rt.instances.get_mut(&plan.name).map(|inst| {
            inst.finished = true;
            inst.finished_at = Some(Instant::now());
            inst.console = None;
            inst.status.exit_code = exit_code;
            let (state, run) = verdict(
                exit_code,
                error.is_some(),
                inst.stop_requested,
                inst.timed_out,
            );
            inst.status.state = state;
            inst.run_id.clone().map(|id| (id, run))
        })
    };
    {
        let state = d
            .rt()
            .instances
            .get(&plan.name)
            .map_or(InstanceState::Failed, |i| i.status.state);
        let detail = match (&error, exit_code) {
            (Some(e), _) => Some(format!("{e:#}")),
            (None, Some(c)) => Some(format!("exit code {c}")),
            (None, None) => None,
        };
        d.instance_event(&plan.project, &plan.spec.name, &plan.name, state, detail);
    }
    if let Some(Some((id, status))) = run_update {
        crate::sched::finish_run(&d, &plan.project, &plan.spec.name, &id, status, exit_code);
    }
    crate::network::refresh(&d).await;
    d.reconcile.notify_one();
}

async fn append_log(path: &Path, text: &str) {
    if let Ok(mut f) = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await
    {
        let _ = f.write_all(text.as_bytes()).await;
    }
}

fn stop_requested(d: &Daemon, name: &str) -> bool {
    d.rt().instances.get(name).is_none_or(|i| i.stop_requested)
}

/// Returns the exit code if known.
async fn boot_and_wait(d: &Arc<Daemon>, plan: &Plan) -> Result<Option<i32>> {
    let mut logs = Vec::new();
    let result = boot_and_wait_inner(d, plan, &mut logs).await;
    // All the output is in the log before anything is appended to it.
    finish(&mut logs).await;
    result
}

async fn finish(logs: &mut [FifoLog]) {
    for log in logs {
        log.finish().await;
    }
}

async fn boot_and_wait_inner(
    d: &Arc<Daemon>,
    plan: &Plan,
    logs: &mut Vec<FifoLog>,
) -> Result<Option<i32>> {
    tokio::fs::create_dir_all(&plan.dir).await?;
    d.set_state(&plan.name, InstanceState::Pulling);

    // Pulling an image can take long: a stop doesn't wait for it.
    let from = crate::snapshots::start(d, &plan.project, &plan.record, plan.slot)?;
    // A container has no use for the snapshot without its memory.
    let from = from.filter(|f| !f.afresh || plan.spec.kind == WorkloadKind::Vm);
    let prepare = async {
        match (plan.spec.kind, &from) {
            (WorkloadKind::Container, None) => prepare_container(d, plan).await,
            (WorkloadKind::Container, Some(from)) => resume_container(d, plan, from).await,
            (WorkloadKind::Vm, from) => prepare_vm(d, plan, from.as_ref()).await,
        }
    };
    let Prepared {
        mut vm,
        image_digest,
        memory,
    } = tokio::select! {
        prepared = prepare => prepared?,
        () = plan.stop.notified() => return Ok(None),
    };
    if let Some(i) = d.rt().instances.get_mut(&plan.name) {
        i.image_digest = image_digest;
    }
    if stop_requested(d, &plan.name) {
        return Ok(None);
    }
    d.set_state(&plan.name, InstanceState::Starting);

    // A saved VM has the queues and room to grow it was booted with.
    let (multi_queue, hotplug) = match &memory {
        Some(m) => (m.saved.multi_queue, m.saved.hotplug),
        None => (ownlab_vmm::queue_pairs(vm.cpus) > 1, vm.hotplug),
    };
    let mut taps = Vec::new();
    for (i, a) in plan.nets.iter().enumerate() {
        d.links
            .create_tap(&a.tap, multi_queue, a.gateway, a.ip, a.ip6)
            .await
            .with_context(|| format!("creating TAP {}", a.tap))?;
        let pairs = match &memory {
            Some(m) => m.saved.nets.get(i).map_or(1, |n| n.queue_pairs),
            None => ownlab_vmm::queue_pairs(vm.cpus),
        };
        taps.push(ownlab_net::links::open_tap(&a.tap, pairs)?);
    }
    crate::network::refresh(d).await;

    if plan.spec.kind == WorkloadKind::Container {
        // The workload's output and the guest's, capped (the VMM writes
        // files unbounded).
        for (name, output) in [("console", &mut vm.console), ("serial", &mut vm.serial)] {
            let fifo = plan.dir.join(format!("{name}.fifo"));
            logs.push(FifoLog::start(
                &fifo,
                plan.log_dir.join(format!("{name}.log")),
            )?);
            *output = Output::File(fifo);
        }
    }

    // From when the guest runs, its disks no longer fit the snapshot: it
    // must be on record by then that this start is used up.
    let use_up = async || match (&from, plan.slot) {
        (Some(from), Some(slot)) => {
            crate::snapshots::resumed(
                d,
                &plan.project,
                &plan.spec.name,
                plan.generation,
                slot,
                &from.snapshot,
            )
            .await
        }
        _ => Ok(()),
    };
    let vmm_log = plan.log_dir.join("vmm.log");
    let binary = &d.cfg.tools.cloud_hypervisor;
    let started = if let Some(m) = &memory {
        ownlab_vmm::restore(binary, &vm, &m.dir, &m.saved.nets, taps, &vmm_log).await
    } else {
        use_up().await?;
        ownlab_vmm::start(binary, &vm, taps, &vmm_log).await
    };
    for log in logs.iter_mut() {
        log.vmm_started();
    }
    let mut child = match started {
        Ok(child) => child,
        Err(e) => {
            let log = tokio::fs::read_to_string(&vmm_log)
                .await
                .unwrap_or_default();
            bail!("{e:#}: {}", log.trim());
        }
    };
    let api = ownlab_vmm::Api::new(&vm.api_socket);
    if let Some(m) = &memory {
        let resumed = async {
            use_up().await?;
            api.resume().await?;
            match &m.identity {
                Some(identity) => adopt(plan, identity).await,
                None => Ok(()),
            }
        };
        if let Err(e) = resumed.await {
            kill(&api, &mut child).await;
            return Err(e.context("resuming from the snapshot"));
        }
        tracing::info!(instance = %plan.name, "resumed from a snapshot");
    }
    {
        let mut rt = d.rt();
        if let Some(i) = rt.instances.get_mut(&plan.name) {
            i.status.started_at = Some(time::OffsetDateTime::now_utc());
            i.pid = child.id();
            i.hotplug = hotplug;
        }
    }
    d.set_state(&plan.name, InstanceState::Running);
    tracing::info!(instance = %plan.name, project = %plan.project, "started");
    // Published ports only point at running instances.
    crate::network::refresh(d).await;
    // A snapshot's VM has the size that its workload had then, which may have
    // been changed since.
    let size = |s: &WorkloadSpec| (s.cpus, memory_mib(s));
    if memory.is_some()
        && let Some(from) = &from
        && size(&from.record.spec) != size(&plan.spec)
    {
        let (d, project, workload) = (d.clone(), plan.project.clone(), plan.spec.name.clone());
        tokio::spawn(async move { resize_workload(&d, &project, &workload).await });
    }

    if plan.spec.kind == WorkloadKind::Vm {
        start_console_hub(d, plan, plan.dir.join("serial.sock"));
    }
    let forwarders = forward_sockets(plan);

    let timeout = plan
        .spec
        .timeout
        .map(ownlab_api::resource::Duration::as_std);
    let started = tokio::time::Instant::now();
    let mut events = ownlab_vmm::EventReader::new(plan.dir.join("events.json"));
    let ended = tokio::select! {
        s = child.wait() => Ended::Exited(s?),
        () = plan.stop.notified() => Ended::StopRequested,
        () = async {
            match timeout {
                Some(t) => tokio::time::sleep_until(started + t).await,
                None => std::future::pending().await,
            }
        } => Ended::TimedOut,
        () = watch_guest(d, plan, &mut events) => Ended::Crashed,
    };
    // The workload is going away: stop taking connections on its sockets
    // now rather than accepting ones the guest can no longer serve.
    drop(forwarders);
    let crashed = matches!(ended, Ended::Crashed);
    let on_its_own = crashed || matches!(ended, Ended::Exited(_));
    let status = match ended {
        Ended::Exited(s) => Some(s),
        Ended::StopRequested => graceful_stop(plan, &api, &mut child).await,
        Ended::TimedOut => {
            if let Some(i) = d.rt().instances.get_mut(&plan.name) {
                i.timed_out = true;
                i.stop_requested = true;
                i.status.state = InstanceState::Stopping;
            }
            d.instance_event(
                &plan.project,
                &plan.spec.name,
                &plan.name,
                InstanceState::Stopping,
                Some("timed out".into()),
            );
            graceful_stop(plan, &api, &mut child).await
        }
        // Nothing in the guest is worth shutting down gracefully.
        Ended::Crashed => kill(&api, &mut child).await,
    };
    tracing::info!(instance = %plan.name, ?status, "stopped");
    finish(logs).await;

    match plan.spec.kind {
        WorkloadKind::Container => {
            // The guest init reports an exit code before powering off; an
            // exit without one means the guest or the VMM died.
            let code = exit_code_from_serial(plan).await;
            if unexpected(crashed, on_its_own, code) {
                bail!("{}", unexpected_exit(plan, status).await);
            }
            Ok(code)
        }
        // cloud-hypervisor exits with 0 when the guest powers off, and with
        // an error (or a signal) when the VMM fails or had to be killed.
        WorkloadKind::Vm => Ok(status.and_then(|s| s.code())),
    }
}

/// Whether a container ended otherwise than by its guest init powering off:
/// by itself, without an exit code.
fn unexpected(crashed: bool, on_its_own: bool, code: Option<i32>) -> bool {
    crashed || (on_its_own && code.is_none())
}

/// What is said of an instance that ended, and of the run if it was one.
fn verdict(
    exit_code: Option<i32>,
    error: bool,
    stop_requested: bool,
    timed_out: bool,
) -> (InstanceState, RunStatus) {
    let stopped = stop_requested && !error;
    let state = if exit_code == Some(0) || (stopped && !timed_out) {
        InstanceState::Exited
    } else {
        InstanceState::Failed
    };
    let run = if timed_out {
        RunStatus::TimedOut
    } else if exit_code == Some(0) {
        RunStatus::Succeeded
    } else if stopped {
        RunStatus::Cancelled
    } else {
        RunStatus::Failed
    };
    (state, run)
}

/// Why a container ended although its guest init didn't power off.
async fn unexpected_exit(plan: &Plan, status: Option<ExitStatus>) -> String {
    let events = ownlab_vmm::read_events(&plan.dir.join("events.json")).await;
    let crashed = events.contains("\"panic\"") || events.contains("\"rebooting\"");
    let serial = tail(&plan.log_dir.join("serial.log")).await;
    let vmm_error = tail(&plan.log_dir.join("vmm.log"))
        .await
        .lines()
        .rev()
        .find_map(|l| {
            l.split_once("Fatal error: ")
                .map(|(_, e)| e.trim().to_owned())
        });
    if crashed && !serial.contains("ownlab-init:") {
        return format!(
            "the guest kernel crashed while booting, before ownlab's init started; \
             this usually means too little memory ({} MiB) for the kernel and initramfs",
            memory_mib(&plan.spec)
        );
    }
    if crashed {
        return "the guest init or kernel crashed (see `ownlab logs --previous` and the \
                serial log)"
            .into();
    }
    match vmm_error {
        Some(e) => format!("cloud-hypervisor failed: {e}"),
        None => format!(
            "the guest stopped without reporting an exit code (VMM {})",
            status.map_or_else(|| "killed".to_owned(), |s| s.to_string())
        ),
    }
}

/// Follow cloud-hypervisor's lifecycle events for the instance. Returns
/// only when a container's guest has crashed; otherwise reports notable
/// guest events and keeps waiting.
///
/// A container's guest never reboots on its own: the guest init powers off
/// when the workload ends. A reboot means the init crashed (PID 1 exiting
/// panics the kernel, and `panic=-1` reboots), and cloud-hypervisor would
/// silently boot the workload again inside the same instance. A full VM
/// may reboot normally, so for VMs reboots and panics are only reported.
async fn watch_guest(d: &Daemon, plan: &Plan, events: &mut ownlab_vmm::EventReader) {
    loop {
        let e = events.next().await;
        let what = match e.event.as_str() {
            "panic" => "the guest kernel panicked",
            "rebooting" => "the guest rebooted",
            _ => continue,
        };
        match plan.spec.kind {
            WorkloadKind::Container => return,
            WorkloadKind::Vm => {
                tracing::info!(instance = %plan.name, "{what}");
                d.events.emit(crate::events::event(
                    &plan.project,
                    "instance",
                    plan.name.clone(),
                    Some(&plan.spec.name),
                    if e.event == "panic" {
                        "panicked"
                    } else {
                        "rebooted"
                    },
                    Some(what.to_owned()),
                ));
            }
        }
    }
}

/// Held while a workload's instances are resized: each resize reads the size
/// they are to have, so the last one leaves them with the newest.
static RESIZING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// How long a VMM gets to resize its VM.
const RESIZE_TIMEOUT: Duration = Duration::from_secs(30);

/// Apply a workload's new vCPU count and memory to its live instances
/// without restarting them (`vm.resize`: ACPI CPU hotplug and virtio-mem).
/// If any instance can't be resized live (not running yet, booted without
/// enough hotplug room, or the VMM or guest refuses), the workload's
/// generation is bumped instead, which replaces its instances.
///
/// Those that are to stop or to be replaced anyway don't matter.
pub async fn resize_workload(d: &Arc<Daemon>, project: &Name, workload: &Name) {
    let _turn = RESIZING.lock().await;
    let Some((spec, generation)) = d
        .store
        .load_project(project)
        .ok()
        .and_then(|p| p.workloads.get(workload).cloned())
        .map(|w| (w.spec, w.generation))
    else {
        return;
    };
    let (cpus, memory) = (spec.cpus, memory_mib(&spec));
    let instances: Vec<(String, InstanceState, Option<Hotplug>)> = d
        .rt()
        .instances
        .values()
        .filter(|i| i.live() && !i.stop_requested && i.generation == generation)
        .filter(|i| i.belongs_to(project, workload))
        .map(|i| (i.status.name.clone(), i.status.state, i.hotplug))
        .collect();
    let mut failed = None;
    for (name, state, hotplug) in instances {
        if state != InstanceState::Running {
            failed = Some(format!("{name} is not running yet"));
            break;
        }
        if !hotplug.is_some_and(|h| cpus <= h.max_cpus && memory <= h.max_memory_mib) {
            failed = Some(format!("{name} was booted without room to grow that far"));
            break;
        }
        let api = ownlab_vmm::Api::new(d.cfg.instance_dir(&name).join("api.sock"));
        let resized = tokio::time::timeout(RESIZE_TIMEOUT, api.resize(cpus, memory));
        if let Err(e) = resized
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("its VMM did not answer in time")))
        {
            failed = Some(format!("{name}: {e:#}"));
            break;
        }
        tracing::info!(instance = %name, cpus, memory_mib = memory, "resized");
        d.events.emit(crate::events::event(
            project,
            "instance",
            name,
            Some(workload),
            "resized",
            Some(format!("{cpus} vCPUs, {memory} MiB")),
        ));
    }
    let Some(reason) = failed else {
        return;
    };
    tracing::info!(%project, %workload, "live resize not possible ({reason}); replacing instances");
    let bumped = d
        .mutate(project, |p| {
            if let Some(w) = p.workloads.get_mut(workload)
                && w.spec.cpus == cpus
                && memory_mib(&w.spec) == memory
            {
                w.generation += 1;
                w.completed = None;
            }
            Ok(())
        })
        .await;
    match bumped {
        Ok(()) => d.reconcile.notify_one(),
        Err(e) => {
            tracing::warn!(%project, %workload, "replacing instances after a failed resize: {e:#}");
        }
    }
}

/// How long a connection to a forwarded socket waits for the guest agent.
const SOCKET_WAIT: Duration = Duration::from_secs(30);

/// Host sockets forwarding to guest sockets; closed and removed on drop.
struct Forwarders(Vec<(tokio::task::JoinHandle<()>, PathBuf, u64)>);

impl Drop for Forwarders {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        for (task, path, ino) in &self.0 {
            task.abort();
            // A replacement instance may already have bound the same path;
            // remove only the socket this instance created.
            if std::fs::symlink_metadata(path).is_ok_and(|m| m.ino() == *ino) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// Make the workload's `sockets` available on the host. Each connection to
/// a host socket is relayed through the guest agent to the guest socket.
fn forward_sockets(plan: &Plan) -> Forwarders {
    let mut out = Vec::new();
    for s in &plan.spec.sockets {
        let host = ownlab_client::forwarded_socket(
            plan.project.as_str(),
            plan.spec.name.as_str(),
            s.name.as_str(),
        );
        let (listener, ino) = match bind_private(&host) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(instance = %plan.name, "socket `{}`: {e:#}", s.name);
                continue;
            }
        };
        tracing::info!(instance = %plan.name, host = %host.display(), guest = %s.path, "forwarding socket");
        let vsock = plan.dir.join("vsock.sock");
        let request = serde_json::to_string(&AgentRequest::Forward {
            path: s.path.clone(),
        })
        .unwrap_or_default();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                let vsock = vsock.clone();
                let request = request.clone();
                tokio::spawn(async move {
                    // Right after boot the agent may not listen yet: wait
                    // for it rather than resetting the client.
                    let deadline = tokio::time::Instant::now() + SOCKET_WAIT;
                    let mut guest = loop {
                        match ownlab_vmm::vsock_connect(&vsock, guest::AGENT_PORT).await {
                            Ok(g) => break g,
                            Err(_) if tokio::time::Instant::now() < deadline => {
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            }
                            Err(e) => {
                                tracing::debug!("socket forward: {e:#}");
                                return;
                            }
                        }
                    };
                    if guest
                        .write_all(format!("{request}\n").as_bytes())
                        .await
                        .is_ok()
                    {
                        ownlab_net::relay::relay(&mut conn, &mut guest).await;
                    }
                });
            }
        });
        out.push((task, host, ino));
    }
    Forwarders(out)
}

/// Bind a Unix socket only the daemon's user can reach: its directory is
/// private, and so is the socket.
fn bind_private(path: &Path) -> Result<(tokio::net::UnixListener, u64)> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if let Some(parent) = path.parent() {
        crate::paths::ensure_private_dir(parent)?;
    }
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok((listener, std::fs::symlink_metadata(path)?.ino()))
}

/// Stop the guest, escalating to the VMM and then to SIGKILL. Returns the
/// process's exit status if it could be collected.
async fn graceful_stop(
    plan: &Plan,
    api: &ownlab_vmm::Api,
    child: &mut Child,
) -> Option<ExitStatus> {
    let grace = match plan.spec.kind {
        WorkloadKind::Container => {
            // Ask the guest init to stop the workload. Its agent starts
            // before the workload, so a guest that is still booting is
            // asked once the agent is up (container init ignores the power
            // button).
            let grace = STOP_GRACE + Duration::from_secs(5);
            let ask = async {
                let vsock = plan.dir.join("vsock.sock");
                loop {
                    if let Ok(mut s) = ownlab_vmm::vsock_connect(&vsock, guest::AGENT_PORT).await {
                        let req = serde_json::to_string(&AgentRequest::Stop).unwrap_or_default();
                        let _ = s.write_all(format!("{req}\n").as_bytes()).await;
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            };
            tokio::select! {
                () = ask => grace,
                status = child.wait() => return status.ok(),
                () = tokio::time::sleep(grace) => Duration::ZERO,
            }
        }
        WorkloadKind::Vm => {
            let _ = api.power_button().await;
            VM_STOP_GRACE
        }
    };
    if let Ok(status) = tokio::time::timeout(grace, child.wait()).await {
        return status.ok();
    }
    kill(api, child).await
}

/// End the VMM, by force if it doesn't end on request.
async fn kill(api: &ownlab_vmm::Api, child: &mut Child) -> Option<ExitStatus> {
    let _ = api.shutdown_vmm().await;
    if let Ok(status) = tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
        return status.ok();
    }
    let _ = child.kill().await;
    child.wait().await.ok()
}

/// Why the guest init gave up: its last `fatal:` line.
async fn guest_fatal(plan: &Plan) -> Option<String> {
    let text = tail(&plan.log_dir.join("serial.log")).await;
    let marker = "ownlab-init: fatal: ";
    let pos = text.rfind(marker)?;
    let reason = text[pos + marker.len()..].lines().next()?.trim();
    (!reason.is_empty()).then(|| reason.to_owned())
}

/// The last `OWNLAB_EXIT_CODE=<n>` printed by the guest init.
async fn exit_code_from_serial(plan: &Plan) -> Option<i32> {
    let text = tail(&plan.log_dir.join("serial.log")).await;
    let pos = text.rfind(guest::EXIT_MARKER)?;
    text[pos + guest::EXIT_MARKER.len()..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect::<String>()
        .parse()
        .ok()
}

/// Environment for the workload: image env, then spec env (secrets
/// resolved), then ownlab's own variables.
fn workload_env(d: &Daemon, plan: &Plan, image_env: &[String]) -> Result<Vec<String>> {
    let mut env: Vec<(String, String)> = image_env
        .iter()
        .filter_map(|kv| {
            kv.split_once('=')
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
        })
        .collect();
    if !env.iter().any(|(k, _)| k == "PATH") {
        env.push((
            "PATH".into(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        ));
    }
    let mut set = |k: &str, v: String| {
        env.retain(|(ek, _)| ek != k);
        env.push((k.to_owned(), v));
    };
    let project = d.store.load_project(&plan.project)?;
    for (k, v) in &plan.spec.env {
        let value = match v {
            EnvValue::Literal(s) => s.clone(),
            EnvValue::Secret { secret } => project
                .secrets
                .get(secret)
                .map(|s| s.value.clone())
                .with_context(|| format!("secret `{secret}` does not exist"))?,
        };
        set(k, value);
    }
    set("OWNLAB_PROJECT", plan.project.to_string());
    set("OWNLAB_WORKLOAD", plan.spec.name.to_string());
    set("OWNLAB_INSTANCE", plan.name.clone());
    set(
        "OWNLAB_METADATA_URL",
        format!("http://{}", ownlab_net::METADATA_IP),
    );
    Ok(env.into_iter().map(|(k, v)| format!("{k}={v}")).collect())
}

/// How long a guest resumed from a snapshot gets to take its identity.
const ADOPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Tell a guest resumed from a snapshot who it is now. Until then its
/// packets are dropped: they come from an address that isn't its own.
async fn adopt(plan: &Plan, identity: &Identity) -> Result<()> {
    let mut entropy = [0; 64];
    getrandom::fill(&mut entropy).context("random numbers for the guest")?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let request = AgentRequest::Adopt {
        identity: identity.clone(),
        time: u64::try_from(now.as_nanos())?,
        entropy: hex::encode(entropy),
    };
    tokio::time::timeout(ADOPT_TIMEOUT, ask_agent(&plan.dir, &request))
        .await
        .context("the guest did not answer in time")?
        .context("the guest could not take its new identity")
}

/// Send the agent of the guest with this instance directory a request that
/// is answered with `ok` or what went wrong.
pub async fn ask_agent(instance_dir: &Path, request: &AgentRequest) -> Result<()> {
    let request = serde_json::to_string(request)?;
    let vsock = instance_dir.join("vsock.sock");
    let mut agent = ownlab_vmm::vsock_connect(&vsock, guest::AGENT_PORT).await?;
    agent.write_all(format!("{request}\n").as_bytes()).await?;
    let mut answer = String::new();
    agent.read_to_string(&mut answer).await?;
    match answer.trim() {
        "ok" => Ok(()),
        "" => bail!("the guest agent did not answer"),
        e => bail!("{e}"),
    }
}

/// Where the instance's VMM may write a snapshot.
async fn snapshot_staging(d: &Daemon, plan: &Plan) -> Result<PathBuf> {
    let dir = d.cfg.snapshot_staging_dir(&plan.name);
    tokio::fs::create_dir_all(&dir)
        .await
        .with_context(|| format!("creating {}", dir.display()))?;
    Ok(dir)
}

fn base_vm(plan: &Plan, staging: PathBuf, boot: Boot) -> VmSpec {
    let limits = &plan.spec.limits;
    VmSpec {
        cpus: plan.spec.cpus,
        memory_mib: memory_mib(&plan.spec),
        boot,
        disks: Vec::new(),
        nets: plan
            .nets
            .iter()
            .map(|a| NetSpec {
                tap: a.tap.clone(),
                mac: a.mac.clone(),
            })
            .collect(),
        vsock: None,
        serial: Output::Off,
        console: Output::Off,
        api_socket: plan.dir.join("api.sock"),
        platform_serial: Some(format!("ownlab:{}/{}", plan.project, plan.name)),
        event_monitor: Some(plan.dir.join("events.json")),
        extra_read_paths: Vec::new(),
        snapshot_dir: Some(staging),
        // Full OSes run a watchdog daemon; the container init doesn't.
        watchdog: plan.spec.kind == WorkloadKind::Vm,
        limits: IoLimits {
            disk_bandwidth: limits.disk_bandwidth.map(|b| b.as_u64()),
            disk_iops: limits.disk_iops,
            net_bandwidth: limits.network_bandwidth.map(|b| b.as_u64()),
        },
        hotplug: hotplug_room(&plan.spec),
    }
}

/// Attach persistent volumes; returns guest mounts.
///
/// Volumes that come `from` a snapshot are filled with what it holds.
async fn attach_volumes(
    d: &Daemon,
    plan: &Plan,
    vm: &mut VmSpec,
    from: Option<&Start>,
) -> Result<Vec<GuestMount>> {
    let mut mounts = Vec::new();
    for (i, m) in plan.spec.mounts.iter().enumerate() {
        wait_for_volume(d, plan, &m.volume).await?;
        let saved = match from {
            Some(from) => {
                let saved = from.record.spec.mounts.get(i);
                let saved = saved.context("the snapshot has other volumes")?;
                Some(from.files.volume(&saved.volume))
            }
            None => None,
        };
        let path = volume_image(d, plan, &m.volume, saved.as_deref()).await?;
        let serial = format!("ownlab-vol-{i}");
        let direct = !m.read_only && ownlab_vmm::direct_io_supported(&path);
        if !m.read_only {
            let disk = crate::grow::VolumeDisk {
                serial: serial.clone(),
                size: tokio::fs::metadata(&path).await?.len(),
                path: path.clone(),
            };
            if let Some(i) = d.rt().instances.get_mut(&plan.name) {
                i.volume_disks.insert(m.volume.clone(), disk);
            }
        }
        vm.disks.push(DiskSpec {
            path,
            readonly: m.read_only,
            serial: Some(serial.clone()),
            image_type: "raw".into(),
            direct,
        });
        mounts.push(GuestMount {
            serial,
            path: m.path.clone(),
            read_only: m.read_only,
        });
    }
    Ok(mounts)
}

/// The image of a volume, made if there is none yet. It is made anew from the
/// `saved` one, which the instance's memory goes with, or else from the one it
/// is still to be filled from, if any.
async fn volume_image(
    d: &Daemon,
    plan: &Plan,
    volume: &Name,
    saved: Option<&Path>,
) -> Result<PathBuf> {
    // Copying can take a while, so it is done before anything is locked.
    let p = d.store.load_project(&plan.project)?;
    let rec = p
        .volumes
        .get(volume)
        .with_context(|| format!("volume `{volume}` does not exist"))?;
    let pending = rec.from.as_ref().map(|from| {
        crate::snapshots::Files::of(d, &plan.project, &from.snapshot).volume(&from.volume)
    });
    let copy = match saved.or(pending.as_deref()) {
        Some(image) => {
            let to = d
                .volumes_on(rec.spec.drive.as_ref())?
                .path(plan.project.as_str(), volume.as_str())
                .with_extension("copy");
            ownlab_storage::place_copy(image, &to).await?;
            Some(Copied {
                image: to,
                with_memory: saved.is_some(),
                from: rec.from.clone(),
            })
        }
        None => None,
    };

    let image = place_image(d, plan, volume, copy.as_ref()).await;
    if let (Err(_), Some(copy)) = (&image, copy) {
        let _ = tokio::fs::remove_file(copy.image).await;
    }
    image
}

/// A copy of a snapshot's volume, yet to be put in place.
struct Copied {
    image: PathBuf,
    /// It goes with the memory that the instance goes on from.
    with_memory: bool,
    /// What the volume was to be filled from.
    from: Option<SavedVolume>,
}

/// Put the `copy` in the volume's place, or see that there is an image.
///
/// Nothing is put there once the volume or its workload has been deleted:
/// another volume of that name would get it.
async fn place_image(
    d: &Daemon,
    plan: &Plan,
    volume: &Name,
    copy: Option<&Copied>,
) -> Result<PathBuf> {
    let _guard = d.write_lock.lock().await;
    let old = crate::trash::out_of_the_way(d, &plan.project, volume).await?;
    if d.rt().instances.get(&plan.name).is_none_or(|i| i.orphaned) {
        bail!("the workload was deleted");
    }
    let rec = old
        .volumes
        .get(volume)
        .with_context(|| format!("volume `{volume}` does not exist"))?;
    let volumes = d.volumes_on(rec.spec.drive.as_ref())?;
    let (project, name) = (plan.project.as_str(), volume.as_str());
    let size = rec.spec.size.as_u64();
    let path = volumes.path(project, name);
    if rec.from.is_some() && copy.is_none_or(|c| c.from != rec.from) {
        bail!("volume `{volume}` was taken back to a snapshot meanwhile");
    }
    let Some(copy) = copy else {
        return volumes.ensure(project, name, size).await;
    };
    if !copy.with_memory && rec.from.is_none() {
        // Another instance that reads it was quicker.
        let _ = std::fs::remove_file(&copy.image);
        return volumes.ensure(project, name, size).await;
    }
    // Not in the background, where it would go on without the lock if this
    // instance is stopped. It has to last before it is on record that it is
    // there.
    std::fs::rename(&copy.image, &path)
        .and_then(|()| match path.parent() {
            Some(dir) => std::fs::File::open(dir)?.sync_all(),
            None => Ok(()),
        })
        .with_context(|| format!("putting {} in place", path.display()))?;
    if rec.from.is_some() {
        let mut new = Project::clone(&old);
        if let Some(rec) = new.volumes.get_mut(volume) {
            rec.from = None;
        }
        d.store.save_project(&plan.project, &old, &new)?;
    }
    if copy.with_memory {
        // At its size in the snapshot, which is the one the guest knows; it
        // grows, if it has to, once the guest runs.
        return Ok(path);
    }
    volumes.ensure(project, name, size).await
}

/// Longer than a stopping instance takes to release its resources.
const RELEASE_WAIT: Duration = VM_STOP_GRACE.saturating_add(Duration::from_secs(30));

/// Fail if another live instance holds `volume`, unless that instance is
/// stopping (a replaced job run, an instance of an older generation): then
/// wait for it to release the volume.
async fn wait_for_volume(d: &Daemon, plan: &Plan, volume: &Name) -> Result<()> {
    let deadline = Instant::now() + RELEASE_WAIT;
    loop {
        let holder = volume_holder(&d.rt(), &plan.project, &plan.name, volume);
        match holder {
            None => return Ok(()),
            Some((other, true)) if Instant::now() < deadline => {
                tracing::debug!(instance = %plan.name, %other, "waiting for volume `{volume}`");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Some((other, _)) => bail!("volume `{volume}` is in use by instance {other}"),
        }
    }
}

/// Another instance than `me` that has `volume`, or is about to, and whether it
/// is stopping. One that isn't goes first.
fn volume_holder(
    rt: &crate::daemon::Runtime,
    project: &Name,
    me: &str,
    volume: &Name,
) -> Option<(String, bool)> {
    rt.instances
        .values()
        .filter(|o| o.live() && o.status.name != me && o.status.project == *project)
        .filter(|o| o.volumes.contains(volume))
        .map(|o| (o.status.name.clone(), o.stop_requested))
        .min_by_key(|(_, stopping)| *stopping)
}

/// A container that goes on from a snapshot, as this instance.
async fn resume_container(d: &Arc<Daemon>, plan: &Plan, from: &Start) -> Result<Prepared> {
    let mut vm = container_vm(d, plan).await?;
    // The very image its memory refers to, whatever its tag means now.
    let rootfs = ownlab_vmm::saved::disk(from.files.vm(), guest::ROOT_DISK_SERIAL)?;
    if !rootfs.is_file() {
        bail!("the image it runs is gone ({})", rootfs.display());
    }
    vm.disks.push(root_disk(rootfs));
    let scratch = d.cfg.scratch_dir().join(format!("{}.ext4", plan.name));
    ownlab_storage::place_copy(&from.files.scratch(), &scratch).await?;
    vm.disks.push(scratch_disk(scratch));
    attach_volumes(d, plan, &mut vm, Some(from)).await?;
    // Read when it booted, and never again.
    let config_disk = plan.dir.join("config.img");
    tokio::fs::write(&config_disk, [0; 512]).await?;
    vm.disks.push(config_disk_of(config_disk));

    let dir = plan.dir.join("saved");
    let saved = ownlab_vmm::saved::prepare(from.files.vm(), &vm, &dir)?;
    Ok(Prepared {
        vm,
        image_digest: from.record.image_digest.clone(),
        memory: Some(Memory {
            dir,
            saved,
            identity: Some(Identity {
                hostname: plan.name.clone(),
                interfaces: guest_interfaces(plan),
                nameservers: nameservers(plan),
            }),
        }),
    })
}

fn root_disk(path: PathBuf) -> DiskSpec {
    DiskSpec {
        path,
        readonly: true,
        serial: Some(guest::ROOT_DISK_SERIAL.into()),
        image_type: "raw".into(),
        direct: false,
    }
}

fn scratch_disk(path: PathBuf) -> DiskSpec {
    DiskSpec {
        direct: ownlab_vmm::direct_io_supported(&path),
        path,
        readonly: false,
        serial: Some(guest::SCRATCH_DISK_SERIAL.into()),
        image_type: "raw".into(),
    }
}

fn config_disk_of(path: PathBuf) -> DiskSpec {
    DiskSpec {
        path,
        readonly: true,
        serial: Some(guest::CONFIG_DISK_SERIAL.into()),
        image_type: "raw".into(),
        direct: false,
    }
}

fn guest_interfaces(plan: &Plan) -> Vec<GuestInterface> {
    plan.nets
        .iter()
        .enumerate()
        .map(|(i, a)| GuestInterface {
            mac: a.mac.clone(),
            address: a.ip,
            prefix_len: a.subnet.prefix_len(),
            gateway: a.gateway,
            address6: a.ip6,
            default_route: i == 0,
        })
        .collect()
}

fn nameservers(plan: &Plan) -> Vec<std::net::Ipv4Addr> {
    plan.nets.first().map(|a| a.gateway).into_iter().collect()
}

/// A container's VM, still without disks.
async fn container_vm(d: &Daemon, plan: &Plan) -> Result<VmSpec> {
    let kernel = container_kernel(d).await?;
    let initramfs = d
        .initrd
        .clone()
        .context("the guest initramfs is not available (see daemon log)")?;
    let mut vm = base_vm(
        plan,
        snapshot_staging(d, plan).await?,
        Boot::Kernel {
            kernel,
            initramfs,
            cmdline: kernel_cmdline().into(),
        },
    );
    vm.vsock = Some((plan.cid, plan.dir.join("vsock.sock")));
    Ok(vm)
}

async fn prepare_container(d: &Arc<Daemon>, plan: &Plan) -> Result<Prepared> {
    let mut vm = container_vm(d, plan).await?;
    // On its own: if this instance is stopped meanwhile, the next one finds
    // the image, or goes on waiting for it.
    let image = tokio::spawn({
        let (d, image) = (d.clone(), plan.spec.image.clone());
        // One that was asleep goes on with the image that it had: whoever
        // waits for it isn't to wait for a registry, too.
        let waking = d.sleep.is_waking(&plan.project, &plan.spec.name);
        async move {
            if waking && let Some(image) = d.images.last_container(&image).await {
                return Ok(image);
            }
            crate::registry::pull(&d, &image).await
        }
    })
    .await??;
    d.set_state(&plan.name, InstanceState::Starting);

    vm.disks.push(root_disk(image.rootfs.clone()));
    let scratch = d.cfg.scratch_dir().join(format!("{}.ext4", plan.name));
    let scratch_size = plan
        .spec
        .scratch
        .as_ref()
        .map_or(crate::quota::DEFAULT_SCRATCH, |s| s.size.as_u64());
    if plan.spec.concurrency == ConcurrencyPolicy::Allow {
        let others = {
            let rt = d.rt();
            let of_job = rt.instances.values().filter(|i| {
                i.live()
                    && i.status.name != plan.name
                    && i.belongs_to(&plan.project, &plan.spec.name)
            });
            of_job.count()
        };
        crate::quota::check_runs(d, &plan.project, &plan.spec, others).await?;
    }
    ownlab_storage::create_ext4(
        &d.cfg.tools.mkfs_ext4,
        &scratch,
        scratch_size,
        "ownlab-scratch",
    )
    .await?;
    vm.disks.push(scratch_disk(scratch));
    let mounts = attach_volumes(d, plan, &mut vm, None).await?;

    // argv: Docker semantics for entrypoint/cmd overrides.
    let entrypoint = plan
        .spec
        .entrypoint
        .clone()
        .unwrap_or_else(|| image.config.entrypoint.clone());
    let cmd = match (&plan.spec.command, &plan.spec.entrypoint) {
        (Some(c), _) => c.clone(),
        (None, Some(_)) => Vec::new(),
        (None, None) => image.config.cmd.clone(),
    };
    let argv: Vec<String> = entrypoint.into_iter().chain(cmd).collect();
    if argv.is_empty() {
        bail!(
            "image {} has no entrypoint or command; pass one after `--`",
            plan.spec.image
        );
    }

    let config = GuestConfig {
        project: plan.project.to_string(),
        workload: plan.spec.name.to_string(),
        instance: plan.name.clone(),
        hostname: plan.name.clone(),
        argv,
        env: workload_env(d, plan, &image.config.env)?,
        workdir: if image.config.workdir.is_empty() {
            "/".into()
        } else {
            image.config.workdir.clone()
        },
        user: image.config.user.clone(),
        interfaces: guest_interfaces(plan),
        nameservers: nameservers(plan),
        search: search_domains(plan),
        hosts: plan
            .nets
            .iter()
            .map(|a| (a.ip, plan.name.clone()))
            .take(1)
            .collect(),
        mounts,
        stop_timeout_secs: STOP_GRACE.as_secs(),
        nested_containers: plan.spec.nested_containers,
    };
    let config_disk = plan.dir.join("config.img");
    ownlab_storage::write_config_disk(&config_disk, &config).await?;
    vm.disks.push(config_disk_of(config_disk));
    Ok(Prepared {
        vm,
        image_digest: Some(image.digest),
        memory: None,
    })
}

fn search_domains(plan: &Plan) -> Vec<String> {
    plan.nets
        .iter()
        .map(|a| format!("{}.ownlab.internal", a.network))
        .collect()
}

async fn prepare_vm(d: &Daemon, plan: &Plan, from: Option<&Start>) -> Result<Prepared> {
    let firmware = match d.cfg.settings.firmware.clone() {
        Some(path) => path,
        None => d
            .images
            .firmware()
            .await
            .context("fetching UEFI firmware (or set `firmware` in config.toml)")?,
    };
    let slot = plan.slot.unwrap_or(0);
    let (project, workload) = (plan.project.as_str(), plan.spec.name.as_str());
    let disk = d.cfg.vm_disk(project, workload, slot);
    if let Some(from) = from {
        ownlab_storage::place_copy(&from.files.vm_disk(), &disk).await?;
    }
    let new_disk = !disk.exists();
    let image = &plan.spec.image;
    // A VM keeps its disk, and with it the image that was made from, when
    // its `image` changes.
    let base = if new_disk {
        let base = d.images.fetch_vm_image(image).await?;
        crate::quota::check_image(d, &plan.project, &plan.spec, base.virtual_size)?;
        tokio::fs::create_dir_all(disk.parent().expect("has parent")).await?;
        d.images
            .create_vm_disk(&base, &disk, plan.spec.disk.map(|s| s.as_u64()))
            .await?;
        base.path
    } else {
        let base = d.images.vm_disk_base(&disk, image)?;
        if let Some(size) = plan.spec.disk {
            d.images.grow_vm_disk(&disk, size.as_u64()).await?;
        }
        base
    };
    if plan.slot.is_some() {
        crate::daemon::write_lease(&d.cfg.vm_lease(project, workload, slot), &plan.nets)?;
    }
    d.set_state(&plan.name, InstanceState::Starting);

    let mut vm = base_vm(
        plan,
        snapshot_staging(d, plan).await?,
        Boot::Firmware(firmware),
    );
    // The per-VM disk is a qcow2 overlay; with Landlock, the VMM may only
    // read the base image it is backed by if that is granted explicitly.
    vm.extra_read_paths.push(base);
    vm.serial = Output::Socket(plan.dir.join("serial.sock"));
    vm.disks.push(DiskSpec {
        path: disk.clone(),
        readonly: false,
        serial: Some("ownlab-disk".into()),
        image_type: "qcow2".into(),
        direct: false,
    });

    let seed = plan.dir.join("seed.iso");
    // A fork's disk is an existing one, but its first boot is one of a new
    // machine.
    let new_machine = new_disk || (from.is_some() && !disk.with_extension("id").exists());
    write_seed(d, plan, &disk, new_machine, &seed).await?;
    vm.disks.push(DiskSpec {
        path: seed,
        readonly: true,
        serial: Some("cidata".into()),
        image_type: "raw".into(),
        direct: false,
    });
    // Without its memory, the volumes are as the workload has them now.
    let from = from.filter(|f| !f.afresh);
    let _ = attach_volumes(d, plan, &mut vm, from).await?;

    // Its memory knows the addresses it had, and there is no telling it
    // others: with those gone (a fork), or on another host, it boots.
    let mut memory = None;
    if let Some(from) = from
        && from.record.addresses == crate::snapshots::addresses(&plan.nets)
        && from.record.host == crate::snapshots::host(d).await?
    {
        let dir = plan.dir.join("saved");
        memory = Some(Memory {
            saved: ownlab_vmm::saved::prepare(from.files.vm(), &vm, &dir)?,
            dir,
            identity: None,
        });
    }
    Ok(Prepared {
        vm,
        image_digest: None,
        memory,
    })
}

/// Have cloud-init apply the seed's network config on every boot, not only
/// a new instance's first: addresses can change (a VM made before
/// instances had IPv6 addresses gains one) without a new instance-id.
const VENDOR_DATA: &str = "#cloud-config\nupdates:\n  network:\n    when: [boot]\n";

/// cloud-init's instance-id for a VM. cloud-init runs its once-per-instance
/// steps (SSH host keys, user-data scripts, ownlab's SSH keys and volume
/// mounts) when it sees a new one. As on a cloud, the id is made with the
/// VM's disk and kept beside it (`<slot>.id`): restarts, resizes, and edits
/// to the user-data keep it, so those run once. Only a change to what
/// ownlab itself sets up (`setup`, a digest of the SSH keys and mounts)
/// makes a new id, so added keys and volumes apply at the next boot.
async fn instance_id(
    prefix: &str,
    legacy: Option<String>,
    disk: &Path,
    new_disk: bool,
    setup: &str,
) -> Result<String> {
    let file = disk.with_extension("id");
    // `<id> <setup digest>`; a new disk is a new instance whatever is left.
    let saved = if new_disk {
        None
    } else {
        tokio::fs::read_to_string(&file).await.ok()
    };
    let saved = saved
        .as_deref()
        .and_then(|s| s.trim().split_once(' '))
        .map(|(id, digest)| (id.to_owned(), digest.to_owned()));
    let id = match saved {
        Some((id, digest)) if digest == setup => return Ok(id),
        // A disk from before ids were kept: keep the id it was set up with.
        None if !new_disk && let Some(legacy) = legacy => format!("{prefix}{legacy}"),
        _ => {
            let mut b = [0u8; 6];
            getrandom::fill(&mut b).context("random instance-id")?;
            format!("{prefix}-{}", hex::encode(b))
        }
    };
    tokio::fs::write(&file, format!("{id} {setup}\n"))
        .await
        .with_context(|| format!("writing {}", file.display()))?;
    Ok(id)
}

/// cloud-init `NoCloud` seed: meta-data, user-data, vendor-data,
/// network-config.
async fn write_seed(
    d: &Daemon,
    plan: &Plan,
    disk: &Path,
    new_disk: bool,
    iso: &Path,
) -> Result<()> {
    let dir = plan.dir.join("seed");
    tokio::fs::create_dir_all(&dir).await?;
    // Volumes are attached with these serials ([`attach_volumes`]).
    let mounts = plan
        .spec
        .mounts
        .iter()
        .enumerate()
        .map(|(i, m)| (format!("ownlab-vol-{i}"), m.path.clone(), m.read_only))
        .collect();
    let ownlab = crate::cloudinit::Ownlab {
        ssh_keys: &plan.spec.ssh_keys,
        mounts,
    };
    let instance_id = instance_id(
        &format!("ownlab-{}-{}", plan.project, plan.spec.name),
        // Disks from before ids were kept were set up with the id of
        // their slot and spec generation.
        plan.slot
            .map(|slot| format!("-{slot}-g{}", plan.generation)),
        disk,
        new_disk,
        &ownlab.digest(),
    )
    .await?;
    tokio::fs::write(
        dir.join("meta-data"),
        format!(
            "instance-id: {instance_id}\nlocal-hostname: {}\n",
            plan.name
        ),
    )
    .await?;
    let user_data = crate::cloudinit::user_data(plan.spec.user_data.as_deref(), &ownlab);
    tokio::fs::write(dir.join("user-data"), user_data).await?;
    tokio::fs::write(dir.join("vendor-data"), VENDOR_DATA).await?;

    let mut net = String::from("version: 2\nethernets:\n");
    for (i, a) in plan.nets.iter().enumerate() {
        let _ = writeln!(net, "  eth{i}:");
        let _ = writeln!(net, "    match:\n      macaddress: \"{}\"", a.mac);
        let _ = writeln!(net, "    set-name: eth{i}");
        let v6 = a
            .ip6
            .map(|ip| format!(", \"{ip}/128\""))
            .unwrap_or_default();
        let _ = writeln!(
            net,
            "    addresses: [\"{}/{}\"{v6}]",
            a.ip,
            a.subnet.prefix_len()
        );
        if a.ip6.is_some() {
            net.push_str("    accept-ra: false\n");
        }
        if i == 0 {
            let _ = writeln!(
                net,
                "    routes:\n      - to: default\n        via: {}",
                a.gateway
            );
            if a.ip6.is_some() {
                let _ = writeln!(
                    net,
                    "      - to: \"::/0\"\n        via: \"{}\"\n        on-link: true",
                    ownlab_net::GATEWAY6
                );
            }
            let _ = writeln!(net, "    nameservers:\n      addresses: [{}]", a.gateway);
            let search = search_domains(plan).join(", ");
            let _ = writeln!(net, "      search: [{search}]");
        }
    }
    tokio::fs::write(dir.join("network-config"), net).await?;

    let out = tokio::process::Command::new(&d.cfg.tools.genisoimage)
        .args(["-quiet", "-output"])
        .arg(iso)
        .args(["-volid", "cidata", "-joliet", "-rock"])
        .arg(dir.join("meta-data"))
        .arg(dir.join("user-data"))
        .arg(dir.join("vendor-data"))
        .arg(dir.join("network-config"))
        .kill_on_drop(true)
        .output()
        .await
        .with_context(|| format!("running {}", d.cfg.tools.genisoimage.display()))?;
    if !out.status.success() {
        bail!(
            "genisoimage: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Connect to a VM's serial socket, copy output into `console.log` and to
/// attached consoles, and forward console input.
fn start_console_hub(d: &Arc<Daemon>, plan: &Plan, socket: PathBuf) {
    let (out_tx, _) = tokio::sync::broadcast::channel::<bytes::Bytes>(256);
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(64);
    if let Some(i) = d.rt().instances.get_mut(&plan.name) {
        i.console = Some(ConsoleHub {
            output: out_tx.clone(),
            input: in_tx,
        });
    }
    let log = plan.log_dir.join("console.log");
    tokio::spawn(async move {
        let mut stream = None;
        for _ in 0..100 {
            if let Ok(s) = ownlab_vmm::connect(&socket).await {
                stream = Some(s);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let Some(stream) = stream else { return };
        let (mut r, mut w) = stream.into_split();
        tokio::spawn(async move {
            while let Some(data) = in_rx.recv().await {
                if w.write_all(&data).await.is_err() {
                    break;
                }
            }
        });
        let mut file = crate::logfile::CappedLog::new(log, crate::logfile::MAX_LOG);
        let mut buf = vec![0u8; 8192];
        loop {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let _ = file.write(&buf[..n]).await;
                    let _ = out_tx.send(bytes::Bytes::copy_from_slice(&buf[..n]));
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a stand-in for cloud-hypervisor has been asked to do.
    #[derive(Default)]
    struct Vmm {
        size: std::sync::Mutex<String>,
        refuses: bool,
        /// The first resize waits for this; those after it don't.
        hold: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
        asked: tokio::sync::Notify,
    }

    impl Vmm {
        fn start(self, d: &Daemon, instance: &str) -> Arc<Self> {
            use axum::http::StatusCode;
            let vmm = Arc::new(self);
            let dir = d.cfg.instance_dir(instance);
            std::fs::create_dir_all(&dir).unwrap();
            let socket = tokio::net::UnixListener::bind(dir.join("api.sock")).unwrap();
            let resize = {
                let vmm = vmm.clone();
                async move |body: String| {
                    vmm.asked.notify_one();
                    if vmm.refuses {
                        return StatusCode::INTERNAL_SERVER_ERROR;
                    }
                    let hold = vmm.hold.lock().unwrap().take();
                    if let Some(hold) = hold {
                        hold.await.unwrap();
                    }
                    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
                    let memory = v["desired_ram"].as_u64().unwrap() >> 20;
                    *vmm.size.lock().unwrap() = format!("{}x{memory}", v["desired_vcpus"]);
                    StatusCode::NO_CONTENT
                }
            };
            let router = axum::Router::new().route("/api/v1/vm.resize", axum::routing::put(resize));
            tokio::spawn(async move { axum::serve(socket, router).await });
            vmm
        }

        fn size(&self) -> String {
            self.size.lock().unwrap().clone()
        }
    }

    async fn set_size(d: &Arc<Daemon>, project: &Name, size: &str) -> u64 {
        let (cpus, memory) = size.split_once('x').unwrap();
        let spec: WorkloadSpec = serde_json::from_value(serde_json::json!({
            "name": "web", "kind": "vm", "image": "https://x", "cpus": cpus.parse::<u32>().unwrap(),
            "memory": format!("{memory}MiB"),
        }))
        .unwrap();
        let change = d.mutate(project, |p| {
            let w = p.workloads.entry(spec.name.clone());
            let w = w
                .or_insert_with(|| WorkloadRecord::new(spec.clone(), ownlab_api::api::Origin::Cli));
            w.update(spec, ownlab_api::api::Origin::Cli);
            Ok(w.generation)
        });
        change.await.unwrap()
    }

    fn running(name: &str, project: &str, generation: u64) -> crate::daemon::Instance {
        let mut i = crate::network::test_instance(name, project, "web", false);
        i.generation = generation;
        i.hotplug = Some(Hotplug {
            max_cpus: 4,
            max_memory_mib: 1024,
        });
        i
    }

    /// The model is `proofs/Ownlab/Resize.lean`.
    #[tokio::test]
    async fn instances_are_resized_as_the_model_says() {
        let dir = tempfile::tempdir().unwrap();
        let d = crate::inner::test_daemon(dir.path());
        let vectors = include_str!("../testdata/resizes.txt");
        for (case, line) in vectors.lines().skip(2).enumerate() {
            let l: Vec<&str> = line.split(' ').collect();
            let project: Name = format!("p{case}").parse().unwrap();
            let generation = set_size(&d, &project, l[1]).await;
            let mut vmms = Vec::new();
            for (i, inst) in l[0].split(',').filter(|i| *i != "none").enumerate() {
                let f: Vec<&str> = inst.split(':').collect();
                let name = format!("i{case}-{i}");
                let mut inst = running(&name, project.as_str(), generation);
                if f[1] == "false" {
                    inst.status.state = InstanceState::Starting;
                }
                inst.hotplug = f[2].split_once('x').map(|(cpus, memory)| Hotplug {
                    max_cpus: cpus.parse().unwrap(),
                    max_memory_mib: memory.parse().unwrap(),
                });
                d.rt().instances.insert(name.clone(), inst);
                let vmm = Vmm {
                    size: f[0].to_owned().into(),
                    refuses: f[3] == "false",
                    ..Vmm::default()
                };
                vmms.push(vmm.start(&d, &name));
            }
            // These are on their way out, and say nothing about the others.
            let gone = format!("i{case}-gone");
            let mut stopping = running(&gone, project.as_str(), generation);
            stopping.stop_requested = true;
            stopping.status.state = InstanceState::Stopping;
            d.rt().instances.insert(gone, stopping);
            let old = format!("i{case}-old");
            let inst = running(&old, project.as_str(), generation - 1);
            d.rt().instances.insert(old, inst);

            resize_workload(&d, &project, &"web".parse().unwrap()).await;
            let p = d.store.load_project(&project).unwrap();
            let now = p.workloads.values().next().unwrap().generation;
            let sizes: Vec<String> = vmms.iter().map(|v| v.size()).collect();
            let got = match now - generation {
                1 => "replaced".to_owned(),
                _ if sizes.is_empty() => "none".to_owned(),
                _ => sizes.join(","),
            };
            assert_eq!(got, l[3], "{line}");
        }
    }

    #[tokio::test]
    async fn the_last_of_two_resizes_counts() {
        let dir = tempfile::tempdir().unwrap();
        let d = crate::inner::test_daemon(dir.path());
        let project: Name = "shop".parse().unwrap();
        let resize = || {
            let (d, project) = (d.clone(), project.clone());
            tokio::spawn(async move {
                resize_workload(&d, &project, &"web".parse().unwrap()).await;
            })
        };
        let generation = set_size(&d, &project, "1x256").await;
        d.rt()
            .instances
            .insert("web-0".into(), running("web-0", "shop", generation));
        let (go_on, hold) = tokio::sync::oneshot::channel();
        let vmm = Vmm {
            hold: Some(hold).into(),
            ..Vmm::default()
        };
        let vmm = vmm.start(&d, "web-0");

        // The VMM is slow, and the size is changed again meanwhile.
        set_size(&d, &project, "2x256").await;
        let first = resize();
        vmm.asked.notified().await;
        set_size(&d, &project, "4x512").await;
        let second = resize();
        tokio::time::sleep(Duration::from_millis(50)).await;
        go_on.send(()).unwrap();
        first.await.unwrap();
        second.await.unwrap();
        assert_eq!(vmm.size(), "4x512");
        assert_eq!(set_size(&d, &project, "4x512").await, generation);
    }

    /// The model is `proofs/Ownlab/Life.lean`.
    #[tokio::test]
    async fn nothing_is_left_of_an_instance_that_cannot_start() {
        for stopped in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut d = crate::inner::test_daemon(dir.path());
            // Nothing is to be downloaded.
            let cfg = &mut Arc::get_mut(&mut d).unwrap().cfg;
            cfg.settings.kernel = Some(dir.path().join("kernel"));
            let project: Name = "shop".parse().unwrap();
            let generation = set_size(&d, &project, "1x256").await;
            let inst = running("web-0", "shop", generation);
            d.rt().instances.insert("web-0".into(), inst);
            let scratch = d.cfg.scratch_dir().join("web-0.ext4");
            std::fs::create_dir_all(d.cfg.scratch_dir()).unwrap();
            std::fs::write(&scratch, "").unwrap();
            if stopped {
                assert!(d.request_stop("web-0"));
            }
            let p = d.store.load_project(&project).unwrap();
            let record = p.workloads.values().next().unwrap().clone();
            let run = run(d.clone(), project, "web-0".into(), record);
            tokio::time::timeout(Duration::from_secs(30), run)
                .await
                .unwrap();
            assert!(d.rt().instances["web-0"].finished);
            assert!(!d.request_stop("web-0"));
            assert!(!d.cfg.instance_dir("web-0").exists());
            assert!(!d.cfg.snapshot_staging_dir("web-0").exists());
            assert!(!scratch.exists());
        }
    }

    /// Whatever has become of the workload that went back to it.
    #[tokio::test]
    async fn a_volume_is_filled_from_its_snapshot_once() {
        let dir = tempfile::tempdir().unwrap();
        let d = crate::inner::test_daemon(dir.path());
        let project: Name = "shop".parse().unwrap();
        let [snapshot, saved, volume] = ["before", "data", "copy"].map(|n| n.parse().unwrap());
        let size = 1 << 24;
        let generation = set_size(&d, &project, "1x256").await;
        d.mutate(&project, |p| {
            let rec = crate::store::VolumeRecord {
                spec: ownlab_api::resource::VolumeSpec {
                    name: volume,
                    size: bytesize::ByteSize(2 * size),
                    drive: None,
                },
                origin: ownlab_api::api::Origin::Cli,
                database: None,
                from: Some(SavedVolume {
                    snapshot: snapshot.clone(),
                    volume: saved.clone(),
                }),
            };
            p.volumes.insert(rec.spec.name.clone(), rec);
            Ok(())
        })
        .await
        .unwrap();
        let volume: Name = "copy".parse().unwrap();
        let image = crate::snapshots::Files::of(&d, &project, &snapshot).volume(&saved);
        std::fs::create_dir_all(image.parent().unwrap()).unwrap();
        let mut data = b"saved".to_vec();
        data.resize(usize::try_from(size).unwrap(), 0);
        std::fs::write(&image, &data).unwrap();

        let inst = running("web-0", "shop", generation);
        d.rt().instances.insert("web-0".into(), inst);
        let record = d.store.load_project(&project).unwrap();
        let record = record.workloads.values().next().unwrap().clone();
        let plan = Plan {
            project: project.clone(),
            name: "web-0".into(),
            spec: record.spec.clone(),
            nets: Vec::new(),
            cid: 3,
            slot: Some(0),
            generation,
            dir: d.cfg.instance_dir("web-0"),
            log_dir: dir.path().join("logs"),
            stop: Arc::default(),
            record,
        };
        let path = volume_image(&d, &plan, &volume, None).await.unwrap();
        let there = std::fs::read(&path).unwrap();
        assert!(there.starts_with(b"saved"));
        // Grown to what it is to have.
        assert_eq!(there.len() as u64, 2 * size);
        let p = d.store.load_project(&project).unwrap();
        assert_eq!(p.volumes[&volume].from, None);

        // What is written to it since stays.
        std::fs::write(&path, [b"later".to_vec(), there].concat()).unwrap();
        let path = volume_image(&d, &plan, &volume, None).await.unwrap();
        assert!(std::fs::read(&path).unwrap().starts_with(b"later"));
    }

    /// The model is `proofs/Ownlab/Endings.lean`.
    #[test]
    fn endings_are_judged_as_the_model_says() {
        for line in include_str!("../testdata/endings.txt").lines().skip(2) {
            let l: Vec<&str> = line.split(' ').collect();
            let is = |i: usize| l[i] == "true";
            let code = l[4].parse().ok();
            let gone = unexpected(is(0), is(1), code);
            let (state, run) = verdict(code.filter(|_| !gone), gone, is(2), is(3));
            assert_eq!(format!("{state:?} {run:?}"), l[6..].join(" "), "{line}");
        }
    }

    /// The model is `proofs/Ownlab/Mounts.lean`.
    #[test]
    fn volumes_are_shared_as_the_model_says() {
        for line in include_str!("../testdata/holders.txt").lines().skip(2) {
            let l: Vec<&str> = line.split(' ').collect();
            let mut rt = crate::daemon::Runtime::default();
            for (i, inst) in l[1..l.len() - 2].iter().enumerate() {
                let f: Vec<&str> = inst.split(':').collect();
                let name = if f[0] == "me" {
                    "me".into()
                } else {
                    format!("i{i}")
                };
                let project = if f[0] == "elsewhere" { "q" } else { "p" };
                let mut i = crate::network::test_instance(&name, project, "w", false);
                i.finished = f[1] == "finished";
                i.stop_requested = f[1] == "stopping";
                let volumes = f[2].split(',').filter(|v| *v != "none");
                i.volumes = volumes.map(|v| v.parse().unwrap()).collect();
                rt.instances.insert(name, i);
            }
            let holder = volume_holder(&rt, &"p".parse().unwrap(), "me", &l[0].parse().unwrap());
            let got = match holder {
                None => "free",
                Some((_, true)) => "wait",
                Some((_, false)) => "taken",
            };
            assert_eq!(got, l[l.len() - 1], "{line}");
        }
    }

    #[tokio::test]
    async fn instance_ids_stay_with_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("0.qcow2");
        let id = |new, setup: &'static str| {
            let disk = disk.clone();
            async move {
                instance_id("ownlab-p-vm", Some("-0-g3".into()), &disk, new, setup)
                    .await
                    .unwrap()
            }
        };

        // A disk from before ids were kept keeps the one it had.
        assert_eq!(id(false, "a").await, "ownlab-p-vm-0-g3");
        assert_eq!(id(false, "a").await, "ownlab-p-vm-0-g3");
        // New SSH keys or mounts: a new id.
        let second = id(false, "b").await;
        assert!(second.starts_with("ownlab-p-vm-"), "{second}");
        assert_ne!(second, "ownlab-p-vm-0-g3");
        assert_eq!(id(false, "b").await, second);
        // A new disk is a new instance.
        let third = id(true, "b").await;
        assert_ne!(third, second);
        assert_eq!(id(false, "b").await, third);
    }
}
