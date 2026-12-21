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
}
