//! Limits on what is open at once, in total and for each instance, so that
//! one busy (or hostile) instance can't take what others need: every query
//! and flow holds file descriptors.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[derive(Debug)]
pub struct Limiter {
    total: usize,
    per_client: usize,
    open: Mutex<HashMap<IpAddr, usize>>,
}

/// One of the things counted; no longer once dropped.
#[derive(Debug)]
pub struct Slot {
    limiter: Arc<Limiter>,
    client: IpAddr,
}

impl Limiter {
    pub fn new(total: usize, per_client: usize) -> Arc<Self> {
        Arc::new(Self {
            total,
            per_client,
            open: Mutex::default(),
        })
    }

    fn open(&self) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A slot for `client`, unless it or all clients together have too many.
    pub fn acquire(self: &Arc<Self>, client: IpAddr) -> Option<Slot> {
        let mut open = self.open();
        let own = open.get(&client).copied().unwrap_or(0);
        if own >= self.per_client || open.values().sum::<usize>() >= self.total {
            return None;
        }
        open.insert(client, own + 1);
        Some(Slot {
            limiter: Arc::clone(self),
            client,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.limiter.open();
        if let Some(n) = open.get_mut(&self.client) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.client);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_each_client_and_the_total() {
        let limiter = Limiter::new(3, 2);
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);
        let a = [limiter.acquire(ip(1)), limiter.acquire(ip(1))];
        assert!(a.iter().all(Option::is_some));
        assert!(limiter.acquire(ip(1)).is_none());
        let b = limiter.acquire(ip(2));
        assert!(b.is_some());
        assert!(limiter.acquire(ip(3)).is_none());
        drop(a);
        assert!(limiter.acquire(ip(3)).is_some());
        drop(b);
        assert!(limiter.open().is_empty());
    }

    /// Against the model in `proofs/Ownlab/Limiter.lean`.
    #[test]
    fn slots_match_the_model() {
        let mut limiter = Limiter::new(0, 0);
        let mut slots: Vec<(u8, Slot)> = Vec::new();
        for line in include_str!("../testdata/limiter.txt").lines().skip(2) {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words[..] {
                ["limiter", total, per_client] => {
                    slots.clear();
                    limiter = Limiter::new(total.parse().unwrap(), per_client.parse().unwrap());
                }
                ["acquire", client, "=", ok, clients] => {
                    let client = client.parse().unwrap();
                    let slot = limiter.acquire(IpAddr::from([10, 0, 0, client]));
                    assert_eq!(slot.is_some().to_string(), ok, "{line}");
                    slots.extend(slot.map(|s| (client, s)));
                    assert_eq!(limiter.open().len().to_string(), clients, "{line}");
                }
                ["drop", client, "=", clients] => {
                    let client = client.parse().unwrap();
                    let i = slots.iter().position(|(c, _)| *c == client).unwrap();
                    slots.swap_remove(i);
                    assert_eq!(limiter.open().len().to_string(), clients, "{line}");
                }
                _ => unreachable!("{line}"),
            }
        }
    }
}
