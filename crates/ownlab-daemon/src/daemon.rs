//! Shared daemon state.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use ipnet::{Ipv4Net, Ipv6Net};
use ownlab_api::Manifest;
use ownlab_api::api::Origin;
use ownlab_api::error::ValidationError;
use ownlab_api::name::Name;
use ownlab_api::resource::{NetworkSpec, WorkloadKind, WorkloadSpec};
use ownlab_api::status::{InstanceAddress, InstanceState, InstanceStatus};
use ownlab_imds::Signer;
use ownlab_net::firewall::Firewall;
use ownlab_net::links::Links;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast, mpsc};

use crate::paths::Config;
use crate::store::{NetworkRecord, Project, Store, VolumeRecord};

/// S3 credentials of the operator (stored under `keys/`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminKeys {
    pub access_key: String,
    pub secret_key: String,
}

/// Temporary S3 credentials handed to an instance.
#[derive(Debug, Clone)]
pub struct S3Session {
    pub access_key: String,
    pub secret: String,
    pub token: String,
    pub instance: String,
    pub expires: time::OffsetDateTime,
}

/// An instance's interface on one network.
#[derive(Debug, Clone)]
pub struct Attachment {
    pub network: Name,
    pub subnet: Ipv4Net,
    pub ip: Ipv4Addr,
    pub gateway: Ipv4Addr,
    /// The instance's IPv6 address (in the network's /64), which is how
    /// other instances and the tailnet reach it.
    pub ip6: Option<Ipv6Addr>,
    pub tap: String,
    pub mac: String,
}

/// The serial console of a VM: output fan-out and input.
#[derive(Debug, Clone)]
pub struct ConsoleHub {
    pub output: broadcast::Sender<bytes::Bytes>,
    pub input: mpsc::Sender<bytes::Bytes>,
}

/// One instance, from creation until its record is dropped.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // independent facts, not states of one machine
pub struct Instance {
    pub status: InstanceStatus,
    /// Replica slot (services) or `None` for job runs.
    pub slot: Option<u32>,
    pub run_id: Option<String>,
    pub generation: u64,
    pub nets: Vec<Attachment>,
    pub cid: u32,
    pub image_digest: Option<String>,
    /// Volumes in use (for exclusivity).
    pub volumes: Vec<Name>,
    /// Trash entries with volumes that it was using when they were deleted.
    pub trashed: Vec<String>,
    /// The disks of those it may write to, once attached.
    pub volume_disks: BTreeMap<Name, crate::grow::VolumeDisk>,
    pub stop_requested: bool,
    /// Its workload was deleted: it is stopping and belongs to no workload,
    /// even one recreated under the same name.
    pub orphaned: bool,
    pub timed_out: bool,
    pub stop: Arc<Notify>,
    /// The instance task has finished and released all resources.
    pub finished: bool,
    pub finished_at: Option<Instant>,
    pub console: Option<ConsoleHub>,
    /// The cloud-hypervisor process, once started.
    pub pid: Option<u32>,
    /// How far the running VM can be resized live (see
    /// [`crate::instance::resize_workload`]); set once it is running.
    pub hotplug: Option<ownlab_vmm::Hotplug>,
}

impl Instance {
    pub fn live(&self) -> bool {
        !self.finished
    }

    pub fn is_running(&self) -> bool {
        self.status.state == InstanceState::Running
    }

    /// Whether it is an instance of this workload (not of a deleted one of
    /// the same name).
    pub fn belongs_to(&self, project: &Name, workload: &Name) -> bool {
        !self.orphaned && self.status.project == *project && self.status.workload == *workload
    }

    pub fn ips(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.nets.iter().map(|n| n.ip)
    }
}

/// Scheduler bookkeeping per job workload, or database with backups.
#[derive(Debug, Clone)]
pub struct JobState {
    /// The schedule/timezone the next run was computed from.
    pub key: String,
    /// When that was.
    pub since: i64,
    pub next: i64,
}

#[derive(Debug, Default)]
pub struct Runtime {
    pub instances: BTreeMap<String, Instance>,
    pub s3_sessions: HashMap<String, S3Session>,
    pub jobs: HashMap<(Name, Name), JobState>,
    pub next_cid: u32,
    /// Round-robin counters for published ports.
    pub rr: HashMap<(std::net::IpAddr, u16), usize>,
    /// Published ports the supervisor couldn't bind, with the reason.
    pub publish_errors: HashMap<(std::net::IpAddr, u16), String>,
    /// Workloads (project, name) with replicas the reconciler couldn't
    /// start, with the reason.
    pub start_errors: HashMap<(Name, Name), String>,
    /// Addresses VM slots keep, by the file they are kept in
    /// ([`read_leases`]).
    pub leases: BTreeMap<PathBuf, Lease>,
}

/// Published host ports: (bind address, port) to target.
pub type PublishMap = BTreeMap<(std::net::IpAddr, u16), Target>;

/// Where a published host port goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// The instances that run. A workload that sleeps has none, and is woken
    /// by a connection ([`crate::sleep`]).
    Instances(Vec<std::net::SocketAddr>),
    Registry,
    /// The web console's setup page.
    WebSetup,
}

pub struct Daemon {
    pub cfg: Config,
    pub store: Store,
    pub images: ownlab_image::ImageStore,
    /// Volumes on the host's own disk; see [`Daemon::volumes_on`].
    pub own_volumes: ownlab_storage::VolumeStore,
    pub objects: ownlab_s3::Store,
    pub links: Links,
    pub firewall: Firewall,
    pub signer: Signer,
    pub admin: AdminKeys,
    /// The host's IPv6 prefix, which projects' /64s come out of.
    pub prefix6: Ipv6Net,
    /// The host has an IPv6 route to the internet, so instances may use
    /// IPv6 egress (see [`crate::inner`]'s `watch_ipv6`).
    pub ipv6_egress: AtomicBool,
    pub rt: Mutex<Runtime>,
    pub reconcile: Notify,
    /// Shut down and start again, reading `config.toml` anew.
    pub restart: Notify,
    /// Serializes read-modify-write cycles on the store.
    pub write_lock: tokio::sync::Mutex<()>,
    /// Serializes firewall/publish updates.
    pub net_lock: tokio::sync::Mutex<()>,
    pub publish: tokio::sync::watch::Sender<PublishMap>,
    pub initrd: Option<PathBuf>,
    pub shutting_down: AtomicBool,
    pub events: crate::events::Events,
    pub tailscale: Option<crate::tailscale::Tailscale>,
    /// The web console's passkeys and sessions.
    pub web_auth: crate::web::auth::Auth,
    /// The built-in OCI registry, when enabled.
    pub registry: Option<Arc<ownlab_registry::Registry>>,
    /// Managed databases' stats, schedules, and backups in progress.
    pub dbs: crate::databases::Runtime,
    /// Who sleeps, and who is in use.
    pub sleep: Arc<crate::sleep::Sleep>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon").finish_non_exhaustive()
    }
}

/// Addresses by network.
type Lease = BTreeMap<String, Ipv4Addr>;

/// Read the address leases of VM slots:
/// `vms/<project>/<workload>/<slot>.net.json`. They are removed together
/// with the VM's directory.
pub fn read_leases(vms_dir: &Path) -> BTreeMap<PathBuf, Lease> {
    let dirs = |p: &Path| {
        std::fs::read_dir(p)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect::<Vec<_>>()
    };
    dirs(vms_dir)
        .iter()
        .flat_map(|project| dirs(project))
        .flat_map(|workload| dirs(&workload))
        .filter(|file| file.to_string_lossy().ends_with(".net.json"))
        .filter_map(|file| {
            let lease = serde_json::from_slice(&std::fs::read(&file).ok()?).ok()?;
            Some((file, lease))
        })
        .collect()
}

/// Keep the addresses of a VM's slot in `path` ([`read_leases`]).
pub fn write_lease(path: &Path, nets: &[Attachment]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(&lease(nets))?)?;
    Ok(std::fs::rename(&tmp, path)?)
}

fn lease(nets: &[Attachment]) -> Lease {
    nets.iter().map(|a| (a.network.to_string(), a.ip)).collect()
}

/// A short random suffix for instance names.
pub fn random_suffix() -> String {
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let id = uuid::Uuid::new_v4();
    id.as_bytes()[..5]
        .iter()
        .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
        .collect()
}

impl Daemon {
    pub fn rt(&self) -> MutexGuard<'_, Runtime> {
        self.rt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn shutting_down(&self) -> bool {
        self.shutting_down.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Live (not finished) instance owning `ip`, unless its workload was
    /// deleted: it must not pass for one of a new workload of the same name.
    pub fn instance_by_ip(rt: &Runtime, ip: Ipv4Addr) -> Option<&Instance> {
        rt.instances
            .values()
            .find(|i| i.live() && !i.orphaned && i.ips().any(|a| a == ip))
    }

    /// The instance status list of a workload, newest first per slot.
    pub fn instances_of(&self, project: &Name, workload: &Name) -> Vec<InstanceStatus> {
        let rt = self.rt();
        let mut v: Vec<InstanceStatus> = rt
            .instances
            .values()
            .filter(|i| i.belongs_to(project, workload))
            .map(|i| i.status.clone())
            .collect();
        v.sort_by(|a, b| b.started_at.cmp(&a.started_at).then(a.name.cmp(&b.name)));
        v
    }

    /// Ask an instance to stop. Returns false if it was already finished.
    pub fn request_stop(&self, name: &str) -> bool {
        let stopping = Self::ask_to_stop(&mut self.rt(), name);
        if stopping == Some(true) {
            self.say_stopping(name);
        }
        stopping.is_some()
    }

    /// Ask an instance to stop, with the runtime locked. Returns none if it
    /// was already finished, and otherwise whether it is stopping only now,
    /// which is to be said ([`say_stopping`](Self::say_stopping)).
    pub fn ask_to_stop(rt: &mut Runtime, name: &str) -> Option<bool> {
        let inst = rt.instances.get_mut(name).filter(|i| !i.finished)?;
        let mut stopping = false;
        if !inst.stop_requested {
            inst.stop_requested = true;
            if matches!(
                inst.status.state,
                InstanceState::Running | InstanceState::Starting
            ) {
                inst.status.state = InstanceState::Stopping;
                stopping = true;
            }
        }
        inst.stop.notify_one();
        Some(stopping)
    }

    pub fn say_stopping(&self, name: &str) {
        let of = {
            let rt = self.rt();
            let i = rt.instances.get(name);
            i.map(|i| (i.status.project.clone(), i.status.workload.clone()))
        };
        if let Some((project, workload)) = of {
            self.instance_event(&project, &workload, name, InstanceState::Stopping, None);
        }
    }

    pub fn set_state(&self, name: &str, state: InstanceState) {
        let changed = {
            let mut rt = self.rt();
            rt.instances.get_mut(name).and_then(|i| {
                // Don't overwrite "stopping" with a later "running".
                let skip = (i.stop_requested && state == InstanceState::Running)
                    || i.status.state == state;
                if !skip {
                    i.status.state = state;
                }
                (!skip).then(|| (i.status.project.clone(), i.status.workload.clone()))
            })
        };
        if let Some((project, workload)) = changed {
            self.instance_event(&project, &workload, name, state, None);
        }
    }

    pub fn instance_event(
        &self,
        project: &Name,
        workload: &Name,
        instance: &str,
        state: InstanceState,
        detail: Option<String>,
    ) {
        self.events.emit(crate::events::event(
            project,
            "instance",
            instance,
            Some(workload),
            crate::events::state_name(state),
            detail,
        ));
    }

    /// Create an instance record with addresses allocated on every network
    /// of the workload. The caller spawns the instance task.
    pub fn new_instance(
        rt: &mut Runtime,
        project: &Name,
        spec: &WorkloadSpec,
        networks: &BTreeMap<Name, NetworkRecord>,
        generation: u64,
        slot: Option<u32>,
        run_id: Option<String>,
        restarts: u32,
        cfg: &Config,
    ) -> Result<String> {
        let name = loop {
            let name = format!("{}-{}", spec.name, random_suffix());
            // Of any project: directories and sockets are called like it.
            if !rt.instances.contains_key(&name) {
                break name;
            }
        };
        // A VM keeps its MAC and addresses across restarts: the guest's
        // network configuration is written once, on first boot.
        let lease = match (spec.kind, slot) {
            (WorkloadKind::Vm, Some(slot)) => {
                Some(cfg.vm_lease(project.as_str(), spec.name.as_str(), slot))
            }
            _ => None,
        };
        let mac_key = match (&lease, slot) {
            (Some(_), Some(slot)) => format!("{project}/{}/{slot}", spec.name),
            _ => format!("{project}/{name}"),
        };
        let mine: Lease = lease
            .as_ref()
            .and_then(|p| rt.leases.get(p).cloned())
            .unwrap_or_default();
        let mut nets = Vec::new();
        for net in &spec.networks {
            let rec = networks
                .get(net)
                .with_context(|| format!("network `{net}` does not exist"))?;
            // Of all networks: this one's subnets may have been those of a
            // deleted one, whose instances are still stopping.
            let live = rt.instances.values().filter(|i| i.live());
            let live = live.flat_map(|i| i.nets.iter()).map(|a| (a.ip, a.ip6));
            let mut used = ownlab_net::ipam::used(rec.subnet, rec.subnet6, live);
            used.extend(
                rt.leases
                    .iter()
                    .filter(|(p, _)| Some(*p) != lease.as_ref())
                    .flat_map(|(_, l)| l.values().copied()),
            );
            let ip = match mine.get(net.as_str()) {
                Some(ip)
                    if rec.subnet.contains(ip)
                        && *ip != ownlab_net::ipam::gateway(rec.subnet)
                        && !used.contains(ip) =>
                {
                    *ip
                }
                _ => ownlab_net::ipam::allocate(rec.subnet, &used)?,
            };
            nets.push(Attachment {
                network: net.clone(),
                subnet: rec.subnet,
                ip,
                gateway: ownlab_net::ipam::gateway(rec.subnet),
                ip6: rec
                    .subnet6
                    .map(|s6| ownlab_net::ipam::address6(s6, rec.subnet, ip)),
                tap: ownlab_net::links::tap_name(&format!("{project}/{name}"), net.as_str()),
                mac: ownlab_net::links::mac_for(&mac_key, net.as_str()),
            });
        }
        if let Some(path) = lease {
            // Written to disk when the instance starts.
            rt.leases.insert(path, self::lease(&nets));
        }
        if rt.next_cid < 3 {
            rt.next_cid = 3;
        }
        let cid = rt.next_cid;
        rt.next_cid += 1;
        let status = InstanceStatus {
            id: uuid::Uuid::now_v7(),
            name: name.clone(),
            project: project.clone(),
            workload: spec.name.clone(),
            kind: spec.kind,
            state: InstanceState::Pending,
            addresses: nets
                .iter()
                .flat_map(|a| {
                    a.ip6
                        .map(IpAddr::V6)
                        .into_iter()
                        .chain([IpAddr::V4(a.ip)])
                        .map(|ip| InstanceAddress {
                            network: a.network.clone(),
                            ip,
                        })
                })
                .collect(),
            started_at: None,
            exit_code: None,
            restarts,
        };
        rt.instances.insert(
            name.clone(),
            Instance {
                status,
                slot,
                run_id,
                generation,
                nets,
                cid,
                image_digest: None,
                volumes: spec.mounts.iter().map(|m| m.volume.clone()).collect(),
                trashed: Vec::new(),
                volume_disks: BTreeMap::new(),
                stop_requested: false,
                orphaned: false,
                timed_out: false,
                stop: Arc::new(Notify::new()),
                finished: false,
                finished_at: None,
                console: None,
                pid: None,
                hotplug: None,
            },
        );
        Ok(name)
    }

    // ----- desired-state mutation -----

    /// Run `f` on a project's desired state, validate the result as a
    /// whole, and save it. Wakes the reconciler.
    pub async fn mutate<T>(
        self: &Arc<Self>,
        project: &Name,
        f: impl FnOnce(&mut Project) -> Result<T>,
    ) -> Result<T> {
        let guard = self.write_lock.lock().await;
        let old = self.store.load_project(project)?;
        let mut new = Project::clone(&old);
        let out = f(&mut new)?;
        self.commit(project, &old, new).await?;
        drop(guard);
        Ok(out)
    }

    /// Validate `new` as a whole, save it over `old`, and see to what
    /// follows: directories for new buckets, the data of trashed resources
    /// moved to the trash, deleted workloads' instances disowned, events, the
    /// reconciler, and the firewall. The caller holds `write_lock` and
    /// loaded `old` under it.
    ///
    /// All of that happens once the change is saved, even if some of it
    /// fails, which is reported as an error.
    pub async fn commit(
        self: &Arc<Self>,
        project: &Name,
        old: &Project,
        mut new: Project,
    ) -> Result<Project> {
        self.normalize(project, &mut new)?;
        self.check_change(project, old, &new)?;
        crate::quota::check(self, project, old, &new).await?;
        crate::trash::make_way_for(self, project, old, &mut new).await?;
        for name in new.buckets.keys().filter(|n| !old.buckets.contains_key(*n)) {
            self.objects
                .create_bucket(project.as_str(), name.as_str())
                .await?;
        }
        self.store.save_project(project, old, &new)?;
        for e in crate::events::changes(project, old, &new) {
            self.events.emit(e);
        }
        // Before moving their volumes: until a deleted workload's instances
        // have stopped they write to the moved image (a database's last
        // checkpoint lands in the trash, too).
        for name in deleted_workloads(old, &new) {
            self.workload_deleted(project, name);
        }
        let result = crate::trash::move_new(self, project, old, &mut new).await;
        self.reconcile.notify_one();
        crate::network::refresh(self).await;
        result?;
        Ok(new)
    }

    /// After a workload is deleted from the store: disown its instances (the
    /// reconciler stops them), and remove its files once the instances are
    /// gone. This happens before a request is answered, so
    /// a workload recreated under the same name never adopts the old
    /// instances.
    fn workload_deleted(self: &Arc<Self>, project: &Name, workload: &Name) {
        for i in self.rt().instances.values_mut() {
            if i.status.project == *project && i.status.workload == *workload {
                i.orphaned = true;
            }
        }
        tokio::spawn(remove_workload_files(
            self.clone(),
            project.clone(),
            workload.clone(),
        ));
    }

    /// Make what the project's resources imply: databases' workloads,
    /// volumes, and secrets, the project's network (once it has a workload)
    /// and its subnet, and workloads' networking from the policy.
    pub fn normalize(&self, project: &Name, p: &mut Project) -> Result<()> {
        if (!p.workloads.is_empty() || !p.databases.is_empty()) && p.networks.is_empty() {
            let name: Name = crate::policy::DEFAULT_NETWORK.parse().expect("valid name");
            p.networks.insert(
                name.clone(),
                NetworkRecord {
                    spec: NetworkSpec { name, subnet: None },
                    subnet: Ipv4Net::default(),
                    subnet6: None,
                    origin: Origin::Cli,
                },
            );
        }
        crate::databases::materialize(project, p)?;
        self.allocate_subnets(project, p)?;
        crate::policy::derive(p);
        Ok(())
    }

    /// Assign subnets to networks whose record has none yet, and check
    /// explicit subnets don't overlap other networks.
    fn allocate_subnets(&self, project: &Name, p: &mut Project) -> Result<()> {
        let mut others = self.store.all()?;
        others.remove(project);
        let others = || {
            others
                .iter()
                .flat_map(|(proj, p)| p.networks.iter().map(move |(n, rec)| (proj, n, rec)))
        };
        let mut taken: Vec<(String, Ipv4Net)> = others()
            .map(|(proj, name, rec)| (format!("{proj}/{name}"), rec.subnet))
            .collect();
        let mut pending = Vec::new();
        for (name, rec) in &mut p.networks {
            match rec.spec.subnet {
                Some(ipnet::IpNet::V4(net)) => rec.subnet = net.trunc(),
                Some(ipnet::IpNet::V6(_)) => {
                    bail!("network `{name}`: only IPv4 subnets are supported")
                }
                None if rec.subnet.prefix_len() != 0 => {}
                None => {
                    pending.push(name.clone());
                    continue;
                }
            }
            if rec.subnet.prefix_len() > 29 || rec.subnet.prefix_len() < 16 {
                bail!("network `{name}`: subnet must be between /16 and /29");
            }
            taken.push((format!("{project}/{name}"), rec.subnet));
        }
        for i in 0..taken.len() {
            for j in i + 1..taken.len() {
                let (a, b) = (&taken[i], &taken[j]);
                if a.1.contains(&b.1.network()) || b.1.contains(&a.1.network()) {
                    bail!(
                        "subnet {} of network {} overlaps {} of network {}",
                        a.1,
                        a.0,
                        b.1,
                        b.0
                    );
                }
            }
        }
        for name in pending {
            let nets: Vec<Ipv4Net> = taken.iter().map(|(_, n)| *n).collect();
            let subnet = ownlab_net::ipam::allocate_subnet(&nets)?;
            taken.push((format!("{project}/{name}"), subnet));
            if let Some(rec) = p.networks.get_mut(&name) {
                rec.subnet = subnet;
            }
        }

        // A /64 of the host's prefix each, which stays a network's (but
        // for one outside the prefix, if the prefix was changed).
        let mut taken6: Vec<Ipv6Net> = others().filter_map(|(_, _, rec)| rec.subnet6).collect();
        for rec in p.networks.values_mut() {
            match rec.subnet6 {
                Some(s) if self.prefix6.contains(&s) && !taken6.contains(&s) => taken6.push(s),
                _ => {
                    let s = ownlab_net::ipam::allocate_subnet6(self.prefix6, &taken6)?;
                    rec.subnet6 = Some(s);
                    taken6.push(s);
                }
            }
        }
        Ok(())
    }
}

impl Daemon {
    /// The workload that publishes host port `port` on `bind`, its port
    /// there, and whether it sleeps when it isn't used.
    pub fn publishing(&self, bind: IpAddr, port: u16) -> Option<(Name, Name, u16, bool)> {
        let here = |m: &&ownlab_api::net::PortMapping| {
            m.protocol == ownlab_api::net::Protocol::Tcp
                && m.host == port
                && m.bind.unwrap_or_else(|| self.cfg.default_bind()) == bind
        };
        let all = self.store.all().unwrap_or_default();
        all.iter().find_map(|(project, p)| {
            p.workloads.values().find_map(|w| {
                let m = w.spec.ports.iter().find(here)?;
                let sleeps = crate::sleep::idle(w).is_some();
                Some((project.clone(), w.spec.name.clone(), m.guest, sleeps))
            })
        })
    }

    /// Workloads that publish host port `port` on `bind`.
    pub fn workloads_publishing(&self, bind: IpAddr, port: u16) -> Vec<(Name, Name)> {
        let mut out = Vec::new();
        for (project, p) in self.store.all().unwrap_or_default() {
            for w in p.workloads.values() {
                if w.spec.ports.iter().any(|m| {
                    m.host == port && m.bind.unwrap_or_else(|| self.cfg.default_bind()) == bind
                }) {
                    out.push((project.clone(), w.spec.name.clone()));
                }
            }
        }
        out
    }

    /// Why `spec`'s published ports aren't, if the supervisor couldn't bind
    /// them.
    pub fn port_warnings(&self, spec: &WorkloadSpec) -> Vec<String> {
        let rt = self.rt();
        spec.ports
            .iter()
            .filter_map(|m| {
                let bind = m.bind.unwrap_or_else(|| self.cfg.default_bind());
                rt.publish_errors.get(&(bind, m.host)).map(|e| {
                    format!(
                        "host port {} is not published: {e}",
                        SocketAddr::new(bind, m.host)
                    )
                })
            })
            .collect()
    }

    /// Tailscale Services `p` serves that another project's workload
    /// already does.
    fn service_problems(&self, project: &Name, p: &Project) -> Result<Vec<ValidationError>> {
        let mut others = BTreeMap::new();
        for (other, p) in self.store.all()? {
            if other == *project {
                continue;
            }
            for w in p.workloads.values() {
                if let Some(svc) = &w.spec.service {
                    others.insert(svc.name.clone(), format!("{other}/{}", w.spec.name));
                }
            }
        }
        Ok(p.workloads
            .values()
            .filter_map(|w| {
                let svc = w.spec.service.as_ref()?;
                let owner = others.get(&svc.name)?;
                Some(ValidationError::new(
                    format!("workload[{}].service.name", w.spec.name),
                    format!(
                        "service `{}` is already served by workload `{owner}`",
                        svc.name
                    ),
                ))
            })
            .collect())
    }

    /// Everything wrong with a project's state.
    fn problems(&self, project: &Name, p: &Project) -> Result<Vec<ValidationError>> {
        let mut problems = project_problems(project, p);
        problems.extend(port_problems(&self.cfg, &self.store.all()?, project, p));
        problems.extend(self.service_problems(project, p)?);
        problems.extend(drive_problems(p));
        Ok(problems)
    }

    /// The volumes on a drive, or on the host's own disk. It fails if the
    /// drive isn't connected.
    pub fn volumes_on(&self, drive: Option<&Name>) -> Result<ownlab_storage::VolumeStore> {
        match drive {
            None => Ok(self.own_volumes.clone()),
            Some(drive) => Ok(ownlab_storage::VolumeStore::new(
                crate::drives::volumes_dir(drive)?,
                &self.cfg.tools.mkfs_ext4,
            )),
        }
    }

    /// Refuse a change from `old` to `new` that introduces problems. Ones
    /// `old` already had (e.g. from before a check existed) don't block
    /// it, so the change that fixes them can be made.
    pub fn check_change(&self, project: &Name, old: &Project, new: &Project) -> Result<()> {
        let before = self.problems(project, old)?;
        let fresh: Vec<ValidationError> = self
            .problems(project, new)?
            .into_iter()
            .filter(|e| !before.contains(e))
            .chain(crate::databases::change_problems(old, new))
            .chain(shrinks(old, new))
            .chain(moves(old, new))
            .collect();
        if !fresh.is_empty() {
            bail!(ownlab_api::Error::Invalid(fresh));
        }
        Ok(())
    }
}

/// Problems with `p`'s published ports on this host: privileged, the
/// S3 endpoint's, or another project's.
fn port_problems(
    cfg: &Config,
    all: &BTreeMap<Name, Arc<Project>>,
    project: &Name,
    p: &Project,
) -> Vec<ValidationError> {
    let overlap = |a: IpAddr, b: IpAddr| a == b || a.is_unspecified() || b.is_unspecified();
    let default_bind = cfg.default_bind();
    let mut others = Vec::new();
    for (other, p) in all {
        if other == project {
            continue;
        }
        for w in p.workloads.values() {
            for port in &w.spec.ports {
                others.push((
                    port.bind.unwrap_or(default_bind),
                    port.host,
                    format!("{other}/{}", w.spec.name),
                ));
            }
        }
    }
    let mut problems = Vec::new();
    for w in p.workloads.values() {
        for (i, port) in w.spec.ports.iter().enumerate() {
            let bind = port.bind.unwrap_or(default_bind);
            let mut problem = |msg: String| {
                problems.push(ValidationError::new(
                    format!("workload[{}].ports[{i}]", w.spec.name),
                    format!("host port {}: {msg}", port.host),
                ));
            };
            if port.host < cfg.unprivileged_port_start {
                problem(format!(
                    "is privileged (below {}) and the daemon runs without root; use a \
                     higher port, or lower net.ipv4.ip_unprivileged_port_start",
                    cfg.unprivileged_port_start
                ));
            }
            let registry = cfg.registry_port();
            if registry != 0 && port.host == registry && overlap(bind, cfg.registry_bind()) {
                problem(format!(
                    "is the daemon's OCI registry (`[registry] port` in {}); use another port",
                    cfg.config_file.display()
                ));
            }
            let setup = cfg.web_setup_port();
            if setup != 0 && port.host == setup && overlap(bind, cfg.web_setup_bind()) {
                problem(format!(
                    "is the web console's setup page (`[web] setup_port` in {}); use another \
                     port",
                    cfg.config_file.display()
                ));
            }
            if let Some((_, _, owner)) = others
                .iter()
                .find(|(b, h, _)| *h == port.host && overlap(*b, bind))
            {
                problem(format!("is already published by workload `{owner}`"));
            }
        }
    }
    problems
}

/// Where a volume's problems are reported: a database's as its own.
fn volume_path(name: &Name, v: &VolumeRecord, field: &str) -> String {
    let kind = if v.database.is_some() {
        "database"
    } else {
        "volume"
    };
    format!("{kind}[{name}].{field}")
}

/// Volumes on drives that aren't there.
fn drive_problems(p: &Project) -> Vec<ValidationError> {
    p.volumes
        .iter()
        .filter_map(|(name, v)| {
            let e = crate::drives::volumes_dir(v.spec.drive.as_ref()?).err()?;
            Some(ValidationError::new(
                volume_path(name, v, "drive"),
                e.to_string(),
            ))
        })
        .collect()
}

/// The workloads of `old` that `new` doesn't have. One that a database's
/// replaced, or that replaced a database's, is another one of the same name.
pub(crate) fn deleted_workloads<'a>(old: &'a Project, new: &Project) -> Vec<&'a Name> {
    let gone = old.workloads.iter().filter(|(name, o)| {
        let now = new.workloads.get(*name);
        now.is_none_or(|n| n.database != o.database)
    });
    gone.map(|(name, _)| name).collect()
}

/// The volume `name` of `old`, if `n` is still that one.
fn same_volume<'a>(old: &'a Project, name: &Name, n: &VolumeRecord) -> Option<&'a VolumeRecord> {
    let before = old.volumes.get(name)?;
    (before.database == n.database).then_some(before)
}

/// Volumes that would change drives: their data wouldn't follow.
fn moves(old: &Project, new: &Project) -> Vec<ValidationError> {
    let on = |v: &VolumeRecord| {
        v.spec
            .drive
            .as_ref()
            .map_or_else(|| "the host's own disk".to_owned(), |d| format!("`{d}`"))
    };
    new.volumes
        .iter()
        .filter_map(|(name, n)| {
            let o = same_volume(old, name, n)?;
            (o.spec.drive != n.spec.drive).then(|| {
                ValidationError::new(
                    volume_path(name, n, "drive"),
                    format!(
                        "can't change ({} -> {}): its data would stay behind",
                        on(o),
                        on(n)
                    ),
                )
            })
        })
        .collect()
}

/// Volumes and VM disks made smaller: they only grow.
fn shrinks(old: &Project, new: &Project) -> Vec<ValidationError> {
    let mut out = Vec::new();
    let mut check = |path: String, before: bytesize::ByteSize, after: bytesize::ByteSize| {
        if after < before {
            out.push(ValidationError::new(
                path,
                format!("can't shrink ({before} -> {after})"),
            ));
        }
    };
    for (name, n) in &new.volumes {
        // A database's is checked as its `storage`.
        if let Some(o) = same_volume(old, name, n).filter(|_| n.database.is_none()) {
            check(format!("volume[{name}].size"), o.spec.size, n.spec.size);
        }
    }
    for (name, n) in &new.workloads {
        let before = old.workloads.get(name).and_then(|o| o.spec.disk);
        if let (Some(before), Some(after)) = (before, n.spec.disk) {
            check(format!("workload[{name}].disk"), before, after);
        }
    }
    out
}

/// Remove a deleted workload's VM disks and logs once its instances are
/// gone. Nothing is removed if a workload of the same name was created in
/// the meantime: the files are then its files. (Disks left behind this way
/// or by a daemon restart are collected at startup.)
async fn remove_workload_files(d: Arc<Daemon>, project: Name, wname: Name) {
    let of_workload = |i: &Instance| i.status.project == project && i.status.workload == wname;
    // Wait for the instances that existed at deletion, not for instances a
    // recreated workload may start later.
    let instances: Vec<String> = d
        .rt()
        .instances
        .values()
        .filter(|i| of_workload(i))
        .map(|i| i.status.name.clone())
        .collect();
    loop {
        let running = {
            let rt = d.rt();
            instances.iter().any(|n| {
                rt.instances
                    .get(n)
                    .is_some_and(|i| i.live() && of_workload(i))
            })
        };
        if !running {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    // Recreating the workload goes through the same lock.
    let _guard = d.write_lock.lock().await;
    let recreated = d
        .store
        .load_project(&project)
        .map(|p| p.workloads.contains_key(&wname));
    if !matches!(recreated, Ok(false)) {
        return;
    }
    let vms = d.cfg.vm_dir(project.as_str(), wname.as_str());
    d.rt().leases.retain(|file, _| !file.starts_with(&vms));
    let _ = tokio::fs::remove_dir_all(vms).await;
    let _ = tokio::fs::remove_dir_all(
        d.cfg
            .data_dir
            .join("logs")
            .join(project.as_str())
            .join(wname.as_str()),
    )
    .await;
}

/// Problems with a project's resources as a whole (references, ports,
/// names, schedules, ...).
pub fn project_problems(project: &Name, p: &Project) -> Vec<ValidationError> {
    let m: Manifest = p.to_manifest(project);
    let mut problems = m.validate().err().unwrap_or_default();
    for w in p.workloads.values() {
        // The host end of a forwarded socket lives under the runtime dir,
        // which with long names can exceed the Unix socket path limit.
        for s in &w.spec.sockets {
            let host = ownlab_client::forwarded_socket(
                project.as_str(),
                w.spec.name.as_str(),
                s.name.as_str(),
            );
            let len = host.as_os_str().len();
            if len > ownlab_api::manifest::MAX_SOCKET_PATH {
                problems.push(ValidationError::new(
                    format!("workload[{}].sockets", w.spec.name),
                    format!(
                        "`{}` would be forwarded to {} ({len} bytes), longer than the Unix \
                         socket limit of {} bytes; use shorter names",
                        s.name,
                        host.display(),
                        ownlab_api::manifest::MAX_SOCKET_PATH,
                    ),
                ));
            }
        }
        if let Some(schedule) = &w.spec.schedule
            && let Err(e) = ownlab_sched::validate(schedule, w.spec.timezone.as_deref())
        {
            problems.push(ValidationError::new(
                format!("workload[{}].schedule", w.spec.name),
                format!("{e:#}"),
            ));
        }
    }
    for db in p.databases.values() {
        if let Some(b) = &db.spec.backup
            && let Err(e) = ownlab_sched::validate(&b.schedule, b.timezone.as_deref())
        {
            problems.push(ValidationError::new(
                format!("database[{}].backup.schedule", db.spec.name),
                format!("{e:#}"),
            ));
        }
    }
    // Every replica takes an address; one that finds none never starts.
    for (name, net) in &p.networks {
        let users: Vec<_> = p
            .workloads
            .values()
            .filter(|w| !w.spec.is_job() && w.spec.networks.contains(name))
            .collect();
        let wanted: u64 = users.iter().map(|w| u64::from(w.spec.replicas)).sum();
        let room = ownlab_net::ipam::capacity(net.subnet);
        if wanted > room {
            let names: Vec<_> = users.iter().map(|w| format!("`{}`", w.spec.name)).collect();
            problems.push(ValidationError::new(
                format!("network[{name}]"),
                format!(
                    "subnet {} has addresses for {room} instances, but workload{} {} want \
                     {wanted} replicas",
                    net.subnet,
                    if names.len() == 1 { "" } else { "s" },
                    names.join(", "),
                ),
            ));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use bytesize::ByteSize;
    use ownlab_api::api::Origin;
    use ownlab_api::resource::VolumeSpec;

    use super::*;
    use crate::store::WorkloadRecord;

    fn config() -> Config {
        Config {
            data_dir: PathBuf::default(),
            runtime_dir: PathBuf::default(),
            config_file: PathBuf::default(),
            socket: PathBuf::default(),
            settings: crate::paths::Settings::default(),
            tools: crate::paths::Tools {
                cloud_hypervisor: PathBuf::default(),
                mkfs_erofs: PathBuf::default(),
                mkfs_ext4: PathBuf::default(),
                qemu_img: PathBuf::default(),
                genisoimage: PathBuf::default(),
                tailscaled: PathBuf::default(),
            },
            unprivileged_port_start: 1024,
        }
    }

    fn project(drive: Option<&str>) -> Project {
        let name: Name = "data".parse().unwrap();
        let mut p = Project::default();
        p.volumes.insert(
            name.clone(),
            VolumeRecord {
                spec: VolumeSpec {
                    name,
                    size: ByteSize::gib(1),
                    drive: drive.map(|d| d.parse().unwrap()),
                },
                origin: Origin::Cli,
                database: None,
                from: None,
            },
        );
        p
    }

    /// The volume would start out empty on the other drive.
    #[test]
    fn volumes_stay_on_their_drive() {
        for (from, to) in [(None, Some("a")), (Some("a"), None), (Some("a"), Some("b"))] {
            let problems = moves(&project(from), &project(to));
            assert_eq!(problems.len(), 1, "{from:?} -> {to:?}");
            assert_eq!(problems[0].path, "volume[data].drive");
        }
        assert_eq!(moves(&project(Some("a")), &project(Some("a"))), []);
        assert_eq!(moves(&Project::default(), &project(Some("a"))), []);
        assert_eq!(moves(&project(Some("a")), &Project::default()), []);
    }

    #[test]
    fn volumes_need_their_drive() {
        assert_eq!(drive_problems(&project(None)), []);
        let problems = drive_problems(&project(Some("no-such-drive")));
        assert_eq!(problems.len(), 1);
        assert_eq!(problems[0].path, "volume[data].drive");
    }

    /// The model is `proofs/Ownlab/Published.lean`.
    #[test]
    fn port_problems_match_the_model() {
        let socket = |s: &str| (s != "none").then(|| s.parse::<SocketAddr>().unwrap());
        for case in include_str!("../testdata/published.txt")
            .split("case ")
            .skip(1)
        {
            let mut cfg = config();
            let mut projects = BTreeMap::<Name, Project>::new();
            let mut got = Vec::new();
            let mut expected = Vec::new();
            for line in case.lines().skip(1) {
                let words: Vec<&str> = line.split(' ').collect();
                match words[0] {
                    "host" => {
                        cfg.settings.bind = Some(words[1].parse().unwrap());
                        cfg.unprivileged_port_start = words[2].parse().unwrap();
                        let registry = socket(words[3]);
                        cfg.settings.registry.enabled = registry.is_some();
                        cfg.settings.registry.bind = registry.map(|s| s.ip());
                        cfg.settings.registry.port = registry.map(|s| s.port());
                        let setup = socket(words[4]);
                        cfg.settings.web.enabled = Some(setup.is_some());
                        cfg.settings.web.setup_bind = setup.map(|s| s.ip());
                        cfg.settings.web.setup_port = setup.map(|s| s.port());
                        cfg.settings.tailscale.enabled = true;
                    }
                    "workload" => {
                        let ports = words[3..].iter().map(|p| crate::network::test_port(p));
                        let ports: Vec<_> = ports.collect();
                        let spec = serde_json::json!({
                            "name": words[2], "kind": "container", "image": "x", "ports": ports,
                        });
                        let spec = serde_json::from_value(spec).unwrap();
                        let p = projects.entry(words[1].parse().unwrap()).or_default();
                        p.workloads.insert(
                            words[2].parse().unwrap(),
                            WorkloadRecord::new(spec, Origin::Cli),
                        );
                    }
                    "check" => {
                        let project: Name = words[1].parse().unwrap();
                        let new = projects.get(&project).cloned().unwrap_or_default();
                        let all = projects.clone().into_iter();
                        let all = all.map(|(n, p)| (n, Arc::new(p))).collect();
                        let own = new.to_manifest(&project).validate().err();
                        let own = own.unwrap_or_default().into_iter();
                        let own = own.filter(|e| e.path.contains(".ports["));
                        for e in own.chain(port_problems(&cfg, &all, &project, &new)) {
                            let quoted: Vec<&str> = e.message.split('`').collect();
                            let why = if e.message.contains("is privileged") {
                                "privileged".to_owned()
                            } else if e.message.contains("OCI registry") {
                                "registry".to_owned()
                            } else if e.message.contains("setup page") {
                                "setup".to_owned()
                            } else if e.message.contains("already published by") {
                                format!("taken {}", quoted[1])
                            } else if e.message.contains("published by both") {
                                format!("twice {}", quoted[1])
                            } else if e.message.contains("listed twice") {
                                let workload = e.path.split(['[', ']']).nth(1).unwrap();
                                format!("twice {workload}")
                            } else if e.message.contains("only TCP") {
                                "udp".to_owned()
                            } else {
                                panic!("{e}")
                            };
                            got.push(format!("problem {} {why}", e.path));
                        }
                    }
                    "problem" => expected.push(line.to_owned()),
                    "instance" | "publish" | "idle" => {}
                    other => panic!("{other}"),
                }
            }
            got.sort();
            expected.sort();
            assert_eq!(got, expected, "case {case}");
        }
    }

    /// A stopping instance of a deleted project keeps its addresses to
    /// itself, also when a new project gets its IPv6 subnet.
    #[test]
    fn addresses_of_stopping_instances_are_not_given_out() {
        let cfg = config();
        let spec = serde_json::json!({ "name": "web", "kind": "container", "image": "x" });
        let mut spec: WorkloadSpec = serde_json::from_value(spec).unwrap();
        spec.networks = vec!["default".parse().unwrap()];
        let mut rt = Runtime::default();
        let mut start = |project: &str, subnet: &str| {
            let name: Name = "default".parse().unwrap();
            let rec = NetworkRecord {
                spec: NetworkSpec {
                    name: name.clone(),
                    subnet: None,
                },
                subnet: subnet.parse().unwrap(),
                subnet6: Some("fd00:0:0:1::/64".parse().unwrap()),
                origin: Origin::Cli,
            };
            let nets = BTreeMap::from([(name, rec)]);
            let project = project.parse().unwrap();
            let i = Daemon::new_instance(&mut rt, &project, &spec, &nets, 1, None, None, 0, &cfg);
            let i = rt.instances.get_mut(&i.unwrap()).unwrap();
            i.orphaned = true;
            (i.nets[0].ip, i.nets[0].ip6.unwrap())
        };
        let (old, old6) = start("old", "192.168.7.0/24");
        let (new, new6) = start("new", "10.80.0.0/24");
        assert_ne!(old6, new6);
        assert_eq!(new, Ipv4Addr::new(10, 80, 0, 3));

        // Nor does it pass for an instance of a new workload of its name.
        assert!(Daemon::instance_by_ip(&rt, old).is_none());
        rt.instances.values_mut().for_each(|i| i.orphaned = false);
        assert!(Daemon::instance_by_ip(&rt, old).is_some());
    }
}
