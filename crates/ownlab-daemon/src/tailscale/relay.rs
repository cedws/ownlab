//! Relays from tailscaled's serve to workload instances.
//!
//! A Tailscale Service endpoint proxies to one address, but a workload can
//! have several replicas, whose addresses change as they restart. So each
//! (workload, port) gets a listener on the namespace's loopback, which the
//! serve configuration points at, and which passes connections on to the
//! workload's running instances in turn. Instances can't reach the
//! namespace's loopback.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ownlab_api::name::Name;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// (project, workload, port inside the workload).
pub type Key = (Name, Name, u16);

#[derive(Debug, Default)]
pub struct Relays {
    relays: Mutex<BTreeMap<Key, Relay>>,
}

#[derive(Debug)]
struct Relay {
    addr: SocketAddr,
    targets: Arc<Mutex<Vec<SocketAddr>>>,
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
    /// targets, and close the rest. Returns each relay's address.
    pub async fn sync(&self, want: BTreeMap<Key, Vec<SocketAddr>>) -> BTreeMap<Key, SocketAddr> {
        let missing: Vec<Key> = {
            let mut relays = self.lock();
            relays.retain(|k, _| want.contains_key(k));
            want.keys()
                .filter(|k| !relays.contains_key(*k))
                .cloned()
                .collect()
        };
        for key in missing {
            match TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await {
                Ok(listener) => {
                    let Ok(addr) = listener.local_addr() else {
                        continue;
                    };
                    let targets = Arc::new(Mutex::new(Vec::new()));
                    let task = tokio::spawn(accept(listener, targets.clone()));
                    self.lock().insert(
                        key,
                        Relay {
                            addr,
                            targets,
                            task,
                        },
                    );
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
        want.into_iter()
            .filter_map(|(key, targets)| {
                let relay = relays.get(&key)?;
                *relay.targets.lock().unwrap_or_else(PoisonError::into_inner) = targets;
                Some((key, relay.addr))
            })
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<Key, Relay>> {
        self.relays.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

async fn accept(listener: TcpListener, targets: Arc<Mutex<Vec<SocketAddr>>>) {
    let next = Arc::new(AtomicUsize::new(0));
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
        let target = {
            let targets = targets.lock().unwrap_or_else(PoisonError::into_inner);
            if targets.is_empty() {
                // No instance running: tailscaled answers HTTP with 502.
                continue;
            }
            targets[next.fetch_add(1, Ordering::Relaxed) % targets.len()]
        };
        tokio::spawn(async move {
            match TcpStream::connect(target).await {
                Ok(mut tcp) => {
                    let _ = tokio::io::copy_bidirectional(&mut conn, &mut tcp).await;
                }
                Err(e) => tracing::debug!("tailscale: relay: connecting to {target}: {e}"),
            }
        });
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
    async fn relays_to_targets_in_turn_and_keeps_addresses() {
        let (a, b) = (server(b"a").await, server(b"b").await);
        let relays = Relays::default();
        let got = relays.sync(BTreeMap::from([(key(80), vec![a, b])])).await;
        let addr = got[&key(80)];
        let mut seen = vec![fetch(addr).await, fetch(addr).await];
        seen.sort();
        assert_eq!(seen, [b"a".to_vec(), b"b".to_vec()]);

        // New targets, same listener.
        let got = relays.sync(BTreeMap::from([(key(80), vec![b])])).await;
        assert_eq!(got[&key(80)], addr);
        assert_eq!(fetch(addr).await, b"b");

        // No targets: connections are closed.
        relays.sync(BTreeMap::from([(key(80), vec![])])).await;
        assert_eq!(fetch(addr).await, b"");

        // Gone from `want`: closed.
        relays.sync(BTreeMap::new()).await;
        tokio::task::yield_now().await;
        assert!(relays.lock().is_empty());
    }
}
