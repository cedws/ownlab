//! The lifecycle of one instance: prepare, boot, supervise, stop, clean up.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use ownlab_api::api::RunStatus;
use ownlab_api::guest::{self, AgentRequest, GuestConfig, GuestInterface, GuestMount};
use ownlab_api::name::Name;
use ownlab_api::resource::{EnvValue, WorkloadKind, WorkloadSpec};
use ownlab_api::status::InstanceState;
use ownlab_vmm::{Boot, DiskSpec, NetSpec, Output, VmSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Child;

use crate::daemon::{Attachment, ConsoleHub, Daemon};
use crate::store::WorkloadRecord;

const STOP_GRACE: Duration = Duration::from_secs(10);
const VM_STOP_GRACE: Duration = Duration::from_secs(60);

/// Kernel command line for container microVMs.
fn kernel_cmdline() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "console=ttyS0 reboot=k panic=-1 quiet"
    } else {
        "console=ttyAMA0 panic=-1 quiet"
    }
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
    let _ = tokio::fs::remove_file(d.cfg.scratch_dir().join(format!("{}.ext4", plan.name))).await;

    let (exit_code, error) = match result {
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
            let clean =
                exit_code == Some(0) || (inst.stop_requested && error.is_none() && !inst.timed_out);
            inst.status.state = if clean {
                InstanceState::Exited
            } else {
                InstanceState::Failed
            };
            inst.run_id.clone().map(|id| {
                let status = if inst.timed_out {
                    RunStatus::TimedOut
                } else if exit_code == Some(0) {
                    RunStatus::Succeeded
                } else {
                    RunStatus::Failed
                };
                (id, status)
            })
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
    tokio::fs::create_dir_all(&plan.dir).await?;
    d.set_state(&plan.name, InstanceState::Pulling);

    let (vm, digest) = match plan.spec.kind {
        WorkloadKind::Container => prepare_container(d, plan).await?,
        WorkloadKind::Vm => prepare_vm(d, plan).await?,
    };
    if let Some(i) = d.rt().instances.get_mut(&plan.name) {
        i.image_digest = digest;
    }
    if stop_requested(d, &plan.name) {
        return Ok(None);
    }
    d.set_state(&plan.name, InstanceState::Starting);

    for a in &plan.nets {
        d.links
            .create_tap(&a.tap, a.gateway, a.ip)
            .await
            .with_context(|| format!("creating TAP {}", a.tap))?;
    }
    crate::network::refresh(d).await;

    let mut child = ownlab_vmm::spawn(
        &d.cfg.tools.cloud_hypervisor,
        &vm,
        &plan.log_dir.join("vmm.log"),
    )?;
    let api = ownlab_vmm::Api::new(&vm.api_socket);
    if let Err(e) = api.wait_ready(Duration::from_secs(10)).await {
        let _ = child.kill().await;
        let log = tokio::fs::read_to_string(plan.log_dir.join("vmm.log"))
            .await
            .unwrap_or_default();
        bail!("{e}: {}", log.trim());
    }
    {
        let mut rt = d.rt();
        if let Some(i) = rt.instances.get_mut(&plan.name) {
            i.status.started_at = Some(time::OffsetDateTime::now_utc());
            i.pid = child.id();
        }
    }
    d.set_state(&plan.name, InstanceState::Running);
    tracing::info!(instance = %plan.name, project = %plan.project, "started");
    // Published ports only point at running instances.
    crate::network::refresh(d).await;

    if plan.spec.kind == WorkloadKind::Vm {
        start_console_hub(d, plan, plan.dir.join("serial.sock"));
    }

    let timeout = plan
        .spec
        .timeout
        .map(ownlab_api::resource::Duration::as_std);
    let started = tokio::time::Instant::now();
    let status = tokio::select! {
        s = child.wait() => Some(s?),
        () = plan.stop.notified() => None,
        () = async {
            match timeout {
                Some(t) => tokio::time::sleep_until(started + t).await,
                None => std::future::pending().await,
            }
        } => {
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
            None
        }
    };
    let status = match status {
        Some(s) => Some(s),
        None => graceful_stop(plan, &api, &mut child).await,
    };
    tracing::info!(instance = %plan.name, ?status, "stopped");

    Ok(match plan.spec.kind {
        WorkloadKind::Container => exit_code_from_serial(&plan.log_dir.join("serial.log")).await,
        // cloud-hypervisor exits with 0 when the guest powers off, and with
        // an error (or a signal) when the VMM fails or had to be killed.
        WorkloadKind::Vm => status.and_then(|s| s.code()),
    })
}

/// Stop the guest, escalating to the VMM and then to SIGKILL. Returns the
/// process's exit status if it could be collected.
async fn graceful_stop(
    plan: &Plan,
    api: &ownlab_vmm::Api,
    child: &mut Child,
) -> Option<std::process::ExitStatus> {
    let grace = match plan.spec.kind {
        WorkloadKind::Container => {
            // Ask the guest init to stop the workload.
            let vsock = plan.dir.join("vsock.sock");
            if let Ok(mut s) = ownlab_vmm::vsock_connect(&vsock, guest::AGENT_PORT).await {
                let req = serde_json::to_string(&AgentRequest::Stop).unwrap_or_default();
                let _ = s.write_all(format!("{req}\n").as_bytes()).await;
            } else {
                let _ = api.power_button().await;
            }
            STOP_GRACE + Duration::from_secs(5)
        }
        WorkloadKind::Vm => {
            let _ = api.power_button().await;
            VM_STOP_GRACE
        }
    };
    if let Ok(status) = tokio::time::timeout(grace, child.wait()).await {
        return status.ok();
    }
    let _ = api.shutdown_vmm().await;
    if let Ok(status) = tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
        return status.ok();
    }
    let _ = child.kill().await;
    child.wait().await.ok()
}

/// The last `OWNLAB_EXIT_CODE=<n>` printed by the guest init.
async fn exit_code_from_serial(path: &Path) -> Option<i32> {
    let mut f = tokio::fs::File::open(path).await.ok()?;
    let len = f.metadata().await.ok()?.len();
    let start = len.saturating_sub(64 * 1024);
    let _ = tokio::io::AsyncSeekExt::seek(&mut f, std::io::SeekFrom::Start(start)).await;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).await.ok()?;
    let text = String::from_utf8_lossy(&buf);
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

fn base_vm(plan: &Plan, boot: Boot) -> VmSpec {
    VmSpec {
        cpus: plan.spec.cpus,
        memory_mib: (plan.spec.memory.as_u64() / (1024 * 1024)).max(128),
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
    }
}

/// Attach persistent volumes; returns guest mounts.
async fn attach_volumes(d: &Daemon, plan: &Plan, vm: &mut VmSpec) -> Result<Vec<GuestMount>> {
    let project = d.store.load_project(&plan.project)?;
    let mut mounts = Vec::new();
    for (i, m) in plan.spec.mounts.iter().enumerate() {
        let rec = project
            .volumes
            .get(&m.volume)
            .with_context(|| format!("volume `{}` does not exist", m.volume))?;
        wait_for_volume(d, plan, &m.volume).await?;
        let path = d
            .volumes
            .ensure(
                plan.project.as_str(),
                m.volume.as_str(),
                rec.spec.size.as_u64(),
            )
            .await?;
        let serial = format!("ownlab-vol-{i}");
        vm.disks.push(DiskSpec {
            path,
            readonly: m.read_only,
            serial: Some(serial.clone()),
            image_type: "raw".into(),
        });
        mounts.push(GuestMount {
            serial,
            path: m.path.clone(),
            read_only: m.read_only,
        });
    }
    Ok(mounts)
}

/// Longer than a stopping instance takes to release its resources.
const RELEASE_WAIT: Duration = VM_STOP_GRACE.saturating_add(Duration::from_secs(30));

/// Fail if another live instance holds `volume`, unless that instance is
/// stopping (a replaced job run, an instance of an older generation): then
/// wait for it to release the volume.
async fn wait_for_volume(d: &Daemon, plan: &Plan, volume: &Name) -> Result<()> {
    let deadline = Instant::now() + RELEASE_WAIT;
    loop {
        let holder = {
            let rt = d.rt();
            rt.instances
                .values()
                .find(|o| {
                    o.live()
                        && o.status.name != plan.name
                        && o.status.project == plan.project
                        && o.volumes.contains(volume)
                })
                .map(|o| (o.status.name.clone(), o.stop_requested))
        };
        match holder {
            None => return Ok(()),
            Some((other, true)) if Instant::now() < deadline => {
                if stop_requested(d, &plan.name) {
                    bail!("stopped while waiting for volume `{volume}`");
                }
                tracing::debug!(instance = %plan.name, %other, "waiting for volume `{volume}`");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Some((other, _)) => bail!("volume `{volume}` is in use by instance {other}"),
        }
    }
}

async fn prepare_container(d: &Daemon, plan: &Plan) -> Result<(VmSpec, Option<String>)> {
    let kernel = d
        .cfg
        .settings
        .kernel
        .clone()
        .context("no guest kernel configured: set `kernel` in config.toml")?;
    let initrd = d
        .initrd
        .clone()
        .context("the guest initramfs is not available (see daemon log)")?;
    let image = d.images.pull_container(&plan.spec.image).await?;
    d.set_state(&plan.name, InstanceState::Starting);

    let mut vm = base_vm(
        plan,
        Boot::Kernel {
            kernel,
            initramfs: initrd,
            cmdline: kernel_cmdline().into(),
        },
    );
    vm.serial = Output::File(plan.log_dir.join("serial.log"));
    vm.console = Output::File(plan.log_dir.join("console.log"));
    vm.vsock = Some((plan.cid, plan.dir.join("vsock.sock")));

    vm.disks.push(DiskSpec {
        path: image.rootfs.clone(),
        readonly: true,
        serial: Some(guest::ROOT_DISK_SERIAL.into()),
        image_type: "raw".into(),
    });
    let scratch = d.cfg.scratch_dir().join(format!("{}.ext4", plan.name));
    let scratch_size = plan
        .spec
        .scratch
        .as_ref()
        .map_or(2 << 30, |s| s.size.as_u64());
    ownlab_storage::create_ext4(
        &d.cfg.tools.mkfs_ext4,
        &scratch,
        scratch_size,
        "ownlab-scratch",
    )
    .await?;
    vm.disks.push(DiskSpec {
        path: scratch,
        readonly: false,
        serial: Some(guest::SCRATCH_DISK_SERIAL.into()),
        image_type: "raw".into(),
    });
    let mounts = attach_volumes(d, plan, &mut vm).await?;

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
        interfaces: plan
            .nets
            .iter()
            .enumerate()
            .map(|(i, a)| GuestInterface {
                mac: a.mac.clone(),
                address: a.ip,
                prefix_len: a.subnet.prefix_len(),
                gateway: a.gateway,
                default_route: i == 0,
            })
            .collect(),
        nameservers: plan
            .nets
            .first()
            .map(|a| vec![a.gateway])
            .unwrap_or_default(),
        search: search_domains(plan),
        hosts: plan
            .nets
            .iter()
            .map(|a| (a.ip, plan.name.clone()))
            .take(1)
            .collect(),
        mounts,
        stop_timeout_secs: STOP_GRACE.as_secs(),
    };
    let config_disk = plan.dir.join("config.img");
    ownlab_storage::write_config_disk(&config_disk, &config).await?;
    vm.disks.push(DiskSpec {
        path: config_disk,
        readonly: true,
        serial: Some(guest::CONFIG_DISK_SERIAL.into()),
        image_type: "raw".into(),
    });
    Ok((vm, Some(image.digest)))
}

fn search_domains(plan: &Plan) -> Vec<String> {
    plan.nets
        .iter()
        .map(|a| format!("{}.ownlab.internal", a.network))
        .collect()
}

async fn prepare_vm(d: &Daemon, plan: &Plan) -> Result<(VmSpec, Option<String>)> {
    let firmware = d
        .cfg
        .settings
        .firmware
        .clone()
        .context("no UEFI firmware configured: set `firmware` in config.toml")?;
    let base = d.images.fetch_vm_image(&plan.spec.image).await?;
    d.set_state(&plan.name, InstanceState::Starting);

    let slot = plan.slot.unwrap_or(0);
    let disk = d
        .cfg
        .vm_disk(plan.project.as_str(), plan.spec.name.as_str(), slot);
    if !disk.exists() {
        tokio::fs::create_dir_all(disk.parent().expect("has parent")).await?;
        d.images
            .create_vm_disk(&base, &disk, plan.spec.disk.map(|s| s.as_u64()))
            .await?;
    }

    let mut vm = base_vm(plan, Boot::Firmware(firmware));
    vm.serial = Output::Socket(plan.dir.join("serial.sock"));
    vm.disks.push(DiskSpec {
        path: disk,
        readonly: false,
        serial: Some("ownlab-disk".into()),
        image_type: "qcow2".into(),
    });

    let seed = plan.dir.join("seed.iso");
    write_seed(d, plan, &seed).await?;
    vm.disks.push(DiskSpec {
        path: seed,
        readonly: true,
        serial: Some("cidata".into()),
        image_type: "raw".into(),
    });
    let _ = attach_volumes(d, plan, &mut vm).await?;
    Ok((vm, None))
}

/// cloud-init `NoCloud` seed: meta-data, user-data, network-config.
async fn write_seed(d: &Daemon, plan: &Plan, iso: &Path) -> Result<()> {
    let dir = plan.dir.join("seed");
    tokio::fs::create_dir_all(&dir).await?;
    // cloud-init runs its per-instance steps (user-data scripts, SSH host
    // keys, ...) once per instance-id. Tie it to the VM's disk and spec
    // generation, not to the instance name: a restart keeps the id, while
    // changing the spec (e.g. the user-data) runs cloud-init again.
    let instance_id = match plan.slot {
        Some(slot) => format!(
            "ownlab-{}-{}-{slot}-g{}",
            plan.project, plan.spec.name, plan.generation
        ),
        None => format!("ownlab-{}-{}", plan.project, plan.name),
    };
    tokio::fs::write(
        dir.join("meta-data"),
        format!(
            "instance-id: {instance_id}\nlocal-hostname: {}\n",
            plan.name
        ),
    )
    .await?;
    let user_data =
        crate::cloudinit::user_data(plan.spec.user_data.as_deref(), &plan.spec.ssh_keys);
    tokio::fs::write(dir.join("user-data"), user_data).await?;

    let mut net = String::from("version: 2\nethernets:\n");
    for (i, a) in plan.nets.iter().enumerate() {
        let _ = writeln!(net, "  eth{i}:");
        let _ = writeln!(net, "    match:\n      macaddress: \"{}\"", a.mac);
        let _ = writeln!(net, "    set-name: eth{i}");
        let _ = writeln!(
            net,
            "    addresses: [\"{}/{}\"]",
            a.ip,
            a.subnet.prefix_len()
        );
        if i == 0 {
            let _ = writeln!(
                net,
                "    routes:\n      - to: default\n        via: {}",
                a.gateway
            );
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
        .arg(dir.join("network-config"))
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
            if let Ok(s) = tokio::net::UnixStream::connect(&socket).await {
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
        let Ok(mut file) = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .await
        else {
            return;
        };
        let mut buf = vec![0u8; 8192];
        loop {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let _ = file.write_all(&buf[..n]).await;
                    let _ = out_tx.send(bytes::Bytes::copy_from_slice(&buf[..n]));
                }
            }
        }
    });
}
