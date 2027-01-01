//! Relays from tailscaled's serve to workload instances.
//!
//! A Tailscale Service endpoint proxies to one address, but a workload can
//! have several replicas, whose addresses change as they restart. So each
//! (workload, port) gets a listener on the namespace's loopback, which the
//! serve configuration points at, and which passes connections on to the
//! workload's running instances in turn. They are looked up for each
//! connection ([`crate::sleep::connect`], which also wakes a workload that
//! sleeps): once one stops, its address may be another workload's. Instances
//! can't reach the namespace's loopback.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::future::BoxFuture;
use ownlab_api::name::Name;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::sleep::InUse;

/// (project, workload, port inside the workload).
pub type Key = (Name, Name, u16);

/// Connects to a running instance for a key, if there is one. The workload is
/// in use until the other value is dropped.
pub type Connect = Arc<dyn Fn(Key) -> BoxFuture<'static, Option<(TcpStream, InUse)>> + Send + Sync>;

#[derive(Debug, Default)]
pub struct Relays {
    relays: Mutex<BTreeMap<Key, Relay>>,
}

#[derive(Debug)]
struct Relay {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        // Stops accepting; connections already relayed carry on.
        self.task.abort();
    }
}

impl Relays {
    /// Keep a relay for each key in `want`, passing connections to its
    /// instances, and close the rest. Returns each relay's address.
    pub async fn sync(&self, want: &BTreeSet<Key>, connect: &Connect) -> BTreeMap<Key, SocketAddr> {
        let missing: Vec<Key> = {
            let mut relays = self.lock();
            relays.retain(|k, _| want.contains(k));
            let missing = want.iter().filter(|k| !relays.contains_key(*k));
            missing.cloned().collect()
        };
        for key in missing {
            match TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await {
                Ok(listener) => {
                    let Ok(addr) = listener.local_addr() else {
                        continue;
                    };
                    let task = tokio::spawn(accept(listener, key.clone(), connect.clone()));
                    self.lock().insert(key, Relay { addr, task });
                }
                Err(e) => tracing::warn!(
                    "tailscale: relay for {}/{} port {}: {e}",
                    key.0,
                    key.1,
                    key.2
                ),
            }
        }
        let relays = self.lock();
        relays.iter().map(|(k, r)| (k.clone(), r.addr)).collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<Key, Relay>> {
        self.relays.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whose turn it is to get a connection, if there is anyone.
pub fn turn<T: Copy>(targets: &[T], next: &mut usize) -> Option<T> {
    let target = *targets.get(next.checked_rem(targets.len())?)?;
    *next = next.wrapping_add(1);
    Some(target)
}

async fn accept(listener: TcpListener, key: Key, connect: Connect) {
    loop {
        let mut conn = match listener.accept().await {
            Ok((conn, _)) => conn,
            Err(e) => {
                // E.g. out of file descriptors: back off instead of spinning.
                tracing::warn!("tailscale: relay: accept: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let connected = connect(key.clone());
        tokio::spawn(async move {
            // No instance running: tailscaled answers HTTP with 502.
            if let Some((mut tcp, _in_use)) = connected.await {
                ownlab_net::relay::relay(&mut conn, &mut tcp).await;
            }
        });
    }
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`).
#[cfg(kani)]
mod verified {
    use super::*;

    /// Wherever the count is, even where it starts over, there is a target
    /// if there are any, and it is one of them.
    #[kani::proof]
    #[kani::unwind(5)]
    fn someone_has_the_turn() {
        let all: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= all.len());
        let targets = &all[..len];
        let start: usize = kani::any();
        let mut next = start;
        let target = turn(targets, &mut next);
        assert!(target.is_some() == (len > 0));
        assert!(target.is_none_or(|t| targets.contains(&t)));
        assert!(len == 0 || next == start.wrapping_add(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn key(port: u16) -> Key {
        ("p".parse().unwrap(), "w".parse().unwrap(), port)
    }

    /// A server that answers each connection with `reply`.
    async fn server(reply: &'static [u8]) -> SocketAddr {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                let _ = c.write_all(reply).await;
            }
        });
        addr
    }

    async fn fetch(addr: SocketAddr) -> Vec<u8> {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out).await;
        out
    }

    #[tokio::test]
    async fn relays_to_what_is_there_and_keeps_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let d = crate::inner::test_daemon(dir.path());
        let (a, b) = (server(b"a").await, server(b"b").await);
        let to = Arc::new(Mutex::new(Some(a)));
        let connect: Connect = {
            let to = to.clone();
            Arc::new(move |(project, workload, _)| {
                let to = *to.lock().unwrap();
                let in_use = crate::sleep::hold(&d, &project, &workload);
                Box::pin(async move { Some((TcpStream::connect(to?).await.ok()?, in_use)) })
            })
        };
        let relays = Relays::default();
        let want = BTreeSet::from([key(80)]);
        let addr = relays.sync(&want, &connect).await[&key(80)];
        assert_eq!(fetch(addr).await, b"a");
        assert_eq!(relays.sync(&want, &connect).await[&key(80)], addr);

        // An instance that is gone gets nothing more, from now on.
        *to.lock().unwrap() = Some(b);
        assert_eq!(fetch(addr).await, b"b");
        assert_eq!(fetch(addr).await, b"b");

        // Nobody is there: connections are closed.
        *to.lock().unwrap() = None;
        assert_eq!(fetch(addr).await, b"");

        // Gone from `want`: closed.
        relays.sync(&BTreeSet::new(), &connect).await;
        tokio::task::yield_now().await;
        assert!(relays.lock().is_empty());
    }

    /// The model is `proofs/Ownlab/Small.lean`.
    #[test]
    fn everyone_gets_a_turn_as_the_model_says() {
        let vectors = include_str!("../../testdata/turns.txt");
        for line in vectors.lines().skip(2) {
            let mut next = 0;
            for visit in line.split(' ') {
                let (n, want) = visit.split_once(':').unwrap();
                let targets: Vec<usize> = (0..n.parse().unwrap()).collect();
                let got = turn(&targets, &mut next).map_or("-".into(), |t| t.to_string());
                assert_eq!(got, want, "{line}");
            }
        }
    }
}
