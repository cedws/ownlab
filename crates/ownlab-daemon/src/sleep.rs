//! Workloads that sleep while nobody uses them (`idle` in their spec): their
//! instances are stopped once the last connection is some time ago, and
//! started again for the next one, which waits for them. The model is
//! `proofs/Ownlab/Sleep.lean`.
//!
//! Only connections that ownlab passes on can wake a workload: those to its
//! published ports and its Tailscale Service, and `exec` and consoles. Who
//! sleeps isn't saved: after a start of the daemon all are awake.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ownlab_api::name::Name;
use tokio::net::TcpStream;

use crate::daemon::{Daemon, Instance};
use crate::store::WorkloadRecord;

/// How long a connection waits for a workload to wake.
const WAKE: Duration = Duration::from_secs(60);
/// How long one attempt to connect may take meanwhile. A guest without a
/// network yet doesn't answer, and the kernel takes ever longer to ask again.
const ATTEMPT: Duration = Duration::from_millis(250);
const AGAIN: Duration = Duration::from_millis(50);

/// (project, workload).
pub type Key = (Name, Name);

/// How a workload is being used.
#[derive(Debug)]
struct Use {
    /// Open connections.
    open: usize,
    /// When it last was in use, or wasn't up.
    last: Instant,
    /// The generation of the workload that this is about.
    generation: u64,
    asleep: bool,
    /// A connection woke it, and it isn't up yet.
    waking: bool,
    /// Since when it is up, as far as is known.
    up: Instant,
    /// Whether a connection got through since.
    reached: bool,
    /// Whose turn it is to get a connection.
    next: usize,
}

impl Use {
    fn new(now: Instant) -> Self {
        Self {
            open: 0,
            last: now,
            generation: 0,
            asleep: false,
            waking: false,
            up: now,
            reached: false,
            next: 0,
        }
    }

    /// Returns whether this woke it.
    fn wake(&mut self, now: Instant) -> bool {
        self.last = now;
        self.waking = false;
        std::mem::take(&mut self.asleep)
    }

    fn opened(&mut self, now: Instant) -> bool {
        self.open += 1;
        let waking = self.waking || self.asleep;
        let woke = self.wake(now);
        self.waking = waking;
        woke
    }

    fn closed(&mut self, now: Instant) {
        self.open = self.open.saturating_sub(1);
        self.last = now;
    }

    /// What a pass of the reconciler makes of it. `idle` is none for a
    /// workload that isn't to sleep, and `up` whether all its instances run.
    /// Returns whether it is asleep now.
    fn pass(&mut self, generation: u64, idle: Option<Duration>, up: bool, now: Instant) -> bool {
        // A changed workload is started, for everyone to see whether it does.
        let changed = std::mem::replace(&mut self.generation, generation) != generation;
        match idle {
            Some(_) if self.asleep && !changed => {}
            Some(idle) if up && !changed && self.open == 0 => {
                self.asleep = now.saturating_duration_since(self.last) >= idle;
            }
            _ => {
                self.asleep = false;
                self.last = now;
            }
        }
        if changed || up {
            self.waking = false;
        }
        if self.asleep || !up {
            self.up = now;
            self.reached = false;
        }
        self.asleep
    }

    /// Whether what is refused may just not be listening yet.
    fn coming_up(&self, now: Instant) -> bool {
        !self.reached && now.saturating_duration_since(self.up) < WAKE
    }
}

#[derive(Debug, Default)]
pub struct Sleep {
    uses: Mutex<BTreeMap<Key, Use>>,
}

impl Sleep {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<Key, Use>> {
        self.uses.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn is_asleep(&self, project: &Name, workload: &Name) -> bool {
        let key = (project.clone(), workload.clone());
        self.lock().get(&key).is_some_and(|u| u.asleep)
    }

    /// Whether a connection woke a workload that isn't up yet.
    pub fn is_waking(&self, project: &Name, workload: &Name) -> bool {
        let key = (project.clone(), workload.clone());
        self.lock().get(&key).is_some_and(|u| u.waking)
    }

    /// Whether a workload is to sleep now, given its instances. The caller
    /// holds the runtime's lock until it has told those of one that is to
    /// stop, so that no new connection still gets to them.
    pub fn pass(&self, key: &Key, w: &WorkloadRecord, instances: &[&Instance]) -> Pass {
        let now = Instant::now();
        let live = || instances.iter().filter(|i| i.live());
        let up = live().count() == w.spec.replicas as usize
            && live().all(|i| i.is_running() && i.generation == w.generation);
        let mut uses = self.lock();
        let u = uses.entry(key.clone()).or_insert_with(|| Use::new(now));
        let before = u.asleep;
        let asleep = u.pass(w.generation, idle(w), up, now);
        Pass {
            asleep,
            fell_asleep: asleep && !before,
        }
    }

    /// Forget workloads that are gone.
    pub fn retain(&self, exists: impl Fn(&Key) -> bool) {
        self.lock().retain(|k, u| u.open > 0 || exists(k));
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Pass {
    pub asleep: bool,
    pub fell_asleep: bool,
}

/// After how long without connections a workload sleeps, if it may.
pub fn idle(w: &WorkloadRecord) -> Option<Duration> {
    let idle = w.spec.idle.filter(|_| !w.stopped && !w.is_completed());
    idle.map(ownlab_api::resource::Duration::as_std)
}

/// Something uses a workload for as long as this is kept: it doesn't fall
/// asleep.
#[derive(Debug)]
pub struct InUse {
    sleep: Arc<Sleep>,
    key: Key,
}

impl Drop for InUse {
    fn drop(&mut self) {
        if let Some(u) = self.sleep.lock().get_mut(&self.key) {
            u.closed(Instant::now());
        }
    }
}

/// Keep a workload awake, and wake it if it sleeps.
pub fn hold(d: &Daemon, project: &Name, workload: &Name) -> InUse {
    let key = (project.clone(), workload.clone());
    let now = Instant::now();
    let woke = {
        let mut uses = d.sleep.lock();
        let u = uses.entry(key.clone()).or_insert_with(|| Use::new(now));
        u.opened(now)
    };
    if woke {
        woken(d, &key);
    }
    InUse {
        sleep: d.sleep.clone(),
        key,
    }
}

/// Wake a workload if it sleeps (`ownlab start`).
pub fn wake(d: &Daemon, project: &Name, workload: &Name) {
    let key = (project.clone(), workload.clone());
    let woke = {
        let mut uses = d.sleep.lock();
        uses.get_mut(&key).is_some_and(|u| u.wake(Instant::now()))
    };
    if woke {
        woken(d, &key);
    }
}

fn woken(d: &Daemon, key: &Key) {
    tracing::info!(project = %key.0, workload = %key.1, "woken");
    say(d, key, "woken");
    d.reconcile.notify_one();
}

pub fn say(d: &Daemon, (project, workload): &Key, action: &str) {
    let name = workload.as_str();
    let e = crate::events::event(project, "workload", name, None, action, None);
    d.events.emit(e);
}

/// Whether a workload is there, and one that sleeps when it isn't used.
fn sleeps(d: &Daemon, (project, workload): &Key) -> bool {
    let p = d.store.load_project(project).ok();
    p.is_some_and(|p| p.workloads.get(workload).is_some_and(|w| idle(w).is_some()))
}

/// Connect to a port of one of a workload's running instances, in turn. If
/// it is one that sleeps, wait for it to be there.
pub async fn connect(
    d: &Arc<Daemon>,
    project: &Name,
    workload: &Name,
    port: u16,
) -> Option<(TcpStream, InUse)> {
    let in_use = hold(d, project, workload);
    let key = &in_use.key;
    let deadline = Instant::now() + WAKE;
    loop {
        // Looked up after it is held: what runs now isn't stopped for
        // being idle.
        let targets = crate::tailscale::running_at(d, project, workload);
        let sleeps = sleeps(d, key);
        let (target, coming_up) = match d.sleep.lock().get_mut(key) {
            Some(u) => (
                crate::tailscale::relay::turn(&targets, &mut u.next),
                sleeps && u.coming_up(Instant::now()),
            ),
            None => (None, false),
        };
        if let Some(ip) = target {
            let target = SocketAddr::new(ip, port);
            let attempt = TcpStream::connect(target);
            let connected = if coming_up {
                let timeout = tokio::time::timeout(ATTEMPT, attempt).await;
                timeout.unwrap_or_else(|e| Err(e.into()))
            } else {
                attempt.await
            };
            match connected {
                Ok(tcp) => {
                    if let Some(u) = d.sleep.lock().get_mut(key) {
                        u.reached = true;
                    }
                    return Some((tcp, in_use));
                }
                Err(e) if !coming_up => {
                    tracing::debug!("connecting to {target}: {e}");
                    return None;
                }
                Err(_) => {}
            }
        } else if !sleeps {
            return None;
        }
        if Instant::now() >= deadline {
            tracing::debug!(%project, %workload, "a connection to port {port} has waited in vain");
            return None;
        }
        tokio::time::sleep(AGAIN).await;
    }
}

/// Wait for a workload that was asleep to have a running instance.
pub async fn running(d: &Daemon, in_use: &InUse) {
    let (project, workload) = &in_use.key;
    let deadline = Instant::now() + WAKE;
    while sleeps(d, &in_use.key) && Instant::now() < deadline {
        let up = d
            .rt()
            .instances
            .values()
            .any(|i| i.belongs_to(project, workload) && i.live() && i.is_running());
        if up {
            return;
        }
        tokio::time::sleep(AGAIN).await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use ownlab_api::api::Origin;
    use ownlab_api::status::InstanceState;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    /// The model is `proofs/Ownlab/Sleep.lean`.
    #[test]
    fn workloads_sleep_as_the_model_says() {
        let start = Instant::now();
        let at = |t: &str| start + Duration::from_secs(t.parse().unwrap());
        for line in include_str!("../testdata/sleep.txt").lines().skip(2) {
            let mut u = Use::new(start);
            for step in line.split(' ') {
                let (step, want) = step.split_once('=').unwrap();
                let w: Vec<&str> = step.split(':').collect();
                match w[0] {
                    "open" => {
                        u.opened(at(w[1]));
                    }
                    "close" => u.closed(at(w[1])),
                    "wake" => {
                        u.wake(at(w[1]));
                    }
                    "pass" => {
                        let idle = w[3].parse().ok().map(Duration::from_secs);
                        u.pass(w[2].parse().unwrap(), idle, w[4] == "up", at(w[1]));
                    }
                    _ => panic!("{line}"),
                }
                let got = format!("{}{}", u.open, if u.asleep { "z" } else { "" });
                assert_eq!(got, want, "{step} in {line}");
            }
        }
    }

    struct World {
        d: Arc<Daemon>,
        p: Name,
        w: Name,
        _dir: tempfile::TempDir,
    }

    async fn world(idle: Option<&str>) -> World {
        let dir = tempfile::tempdir().unwrap();
        let d = crate::inner::test_daemon(dir.path());
        let (p, w): (Name, Name) = ("p".parse().unwrap(), "w".parse().unwrap());
        let spec = serde_json::json!({
            "name": "w", "kind": "container", "image": "i", "idle": idle,
            "ports": [{ "host": 18080, "guest": 80 }],
        });
        let rec = WorkloadRecord::new(serde_json::from_value(spec).unwrap(), Origin::Cli);
        d.mutate(&p, |p| {
            p.workloads.insert("w".parse().unwrap(), rec);
            Ok(())
        })
        .await
        .unwrap();
        World { d, p, w, _dir: dir }
    }

    impl World {
        /// An instance of the workload at an address of this machine.
        fn start(&self, name: &str, ip: Ipv4Addr) {
            let mut i = crate::network::test_instance(name, "p", "w", false);
            i.nets.push(crate::daemon::Attachment {
                network: "default".parse().unwrap(),
                subnet: ipnet::Ipv4Net::default(),
                tap: "olt1".into(),
                ip,
                gateway: Ipv4Addr::UNSPECIFIED,
                ip6: None,
                mac: String::new(),
            });
            self.d.rt().instances.insert(name.into(), i);
        }

        /// As the reconciler does.
        fn pass(&self) -> bool {
            let project = self.d.store.load_project(&self.p).unwrap();
            let rt = self.d.rt();
            let mine: Vec<&Instance> = rt.instances.values().collect();
            let key = (self.p.clone(), self.w.clone());
            self.d
                .sleep
                .pass(&key, &project.workloads[&self.w], &mine)
                .asleep
        }

        async fn ask(&self, port: u16) -> Option<String> {
            let (mut tcp, _in_use) = connect(&self.d, &self.p, &self.w, port).await?;
            let mut out = String::new();
            tcp.read_to_string(&mut out).await.unwrap();
            Some(out)
        }
    }

    /// Answers each connection with `reply`.
    async fn serve(ip: Ipv4Addr, port: u16, reply: &'static str) -> u16 {
        let l = TcpListener::bind((ip, port)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                let _ = c.write_all(reply.as_bytes()).await;
            }
        });
        port
    }

    const A: Ipv4Addr = Ipv4Addr::LOCALHOST;
    const B: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

    #[tokio::test]
    async fn instances_get_connections_in_turn() {
        let w = world(None).await;
        let port = serve(A, 0, "a").await;
        serve(B, port, "b").await;
        // Nobody is there, and nobody will be.
        assert_eq!(w.ask(port).await, None);
        w.start("a", A);
        w.start("b", B);
        let mut seen = [w.ask(port).await.unwrap(), w.ask(port).await.unwrap()];
        seen.sort();
        assert_eq!(seen, ["a", "b"]);
        // One that is stopping gets nothing more.
        w.d.set_state("a", InstanceState::Stopping);
        assert_eq!(w.ask(port).await.unwrap(), "b");
        assert_eq!(w.ask(port).await.unwrap(), "b");
    }

    #[tokio::test]
    async fn a_connection_wakes_a_workload_and_waits_for_it() {
        let w = world(Some("1s")).await;
        w.start("a", A);
        assert!(!w.pass());
        let held = hold(&w.d, &w.p, &w.w);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(!w.pass(), "it is in use");
        drop(held);
        assert!(!w.pass(), "it just was in use");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(w.pass());
        w.d.rt().instances.clear();
        assert!(w.pass(), "it stays asleep");

        // A free port, which nothing listens on until later.
        let port = serve(B, 0, "-").await;
        let starts = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(!w.d.sleep.is_asleep(&w.p, &w.w));
            assert!(!w.pass());
            assert!(w.d.sleep.is_waking(&w.p, &w.w));
            w.start("b", A);
            assert!(!w.pass());
            assert!(!w.d.sleep.is_waking(&w.p, &w.w));
            tokio::time::sleep(Duration::from_millis(200)).await;
            serve(A, port, "b").await;
        };
        let (got, ()) = tokio::join!(w.ask(port), starts);
        assert_eq!(got.unwrap(), "b");
        let (events, _) = w.d.events.subscribe();
        assert!(events.iter().any(|e| e.action == "woken"));

        // Once it was there, a port that nobody listens on is refused.
        let unused = {
            let l = TcpListener::bind((A, 0)).await.unwrap();
            l.local_addr().unwrap().port()
        };
        let started = Instant::now();
        assert_eq!(w.ask(unused).await, None);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn nobody_waits_for_a_workload_that_is_stopped() {
        let w = world(Some("1s")).await;
        let stop = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let stop = |p: &mut crate::store::Project| {
                p.workloads.get_mut(&w.w).unwrap().stopped = true;
                Ok(())
            };
            w.d.mutate(&w.p, stop).await.unwrap();
        };
        let (got, ()) = tokio::join!(w.ask(80), stop);
        assert_eq!(got, None);
    }
}
