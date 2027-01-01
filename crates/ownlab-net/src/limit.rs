//! Limits on what is open at once: in total, for each project, and for each
//! instance, so that one busy (or hostile) project can't take what others
//! need: every query and flow holds file descriptors.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

/// A project's name. `None` is whoever isn't an instance, such as the daemon
/// and tailscaled.
pub type Project = Option<Arc<str>>;

/// Which project each instance's addresses belong to. Clones share it.
#[derive(Debug, Clone, Default)]
pub struct Owners(Arc<RwLock<HashMap<IpAddr, Arc<str>>>>);

impl Owners {
    pub(crate) fn set(&self, owners: HashMap<IpAddr, Arc<str>>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = owners;
    }

    pub fn of(&self, ip: IpAddr) -> Project {
        let owners = self.0.read().unwrap_or_else(PoisonError::into_inner);
        owners.get(&ip).cloned()
    }
}

/// The most that may be open.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub total: usize,
    pub per_project: usize,
    /// For each address of an instance.
    pub per_client: usize,
}

#[derive(Debug)]
pub struct Limiter {
    limits: Limits,
    owners: Owners,
    open: Mutex<Open>,
}

/// How many are open; nothing for those without any.
#[derive(Debug, Default)]
struct Open {
    clients: HashMap<IpAddr, usize>,
    projects: HashMap<Project, usize>,
}

/// One of the things counted; no longer once dropped.
#[derive(Debug)]
pub struct Slot {
    limiter: Arc<Limiter>,
    client: IpAddr,
    /// As it was when this was taken: addresses are used again.
    project: Project,
}

impl Limiter {
    pub fn new(owners: &Owners, limits: Limits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            owners: owners.clone(),
            open: Mutex::default(),
        })
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A slot for `client`, unless it, its project, or all together have too
    /// many.
    pub fn acquire(self: &Arc<Self>, client: IpAddr) -> Option<Slot> {
        self.acquire_as(client, self.owners.of(client))
    }

    fn acquire_as(self: &Arc<Self>, client: IpAddr, project: Project) -> Option<Slot> {
        let mut open = self.open();
        let of_client = open.clients.get(&client).copied().unwrap_or(0);
        let of_project = open.projects.get(&project).copied().unwrap_or(0);
        if of_client >= self.limits.per_client
            || of_project >= self.limits.per_project
            || open.projects.values().sum::<usize>() >= self.limits.total
        {
            return None;
        }
        open.clients.insert(client, of_client + 1);
        open.projects.insert(project.clone(), of_project + 1);
        Some(Slot {
            limiter: Arc::clone(self),
            client,
            project,
        })
    }
}

fn release<K: Hash + Eq>(open: &mut HashMap<K, usize>, key: &K) {
    if let Some(n) = open.get_mut(key) {
        *n -= 1;
        if *n == 0 {
            open.remove(key);
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.limiter.open();
        release(&mut open.clients, &self.client);
        release(&mut open.projects, &self.project);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn a_project_leaves_room_for_others() {
        let owners = Owners::default();
        let of = |project: &str, n| (ip(n), Arc::from(project));
        owners.set(HashMap::from([of("a", 1), of("a", 2), of("b", 3)]));
        let limits = Limits {
            total: 4,
            per_project: 3,
            per_client: 2,
        };
        let limiter = Limiter::new(&owners, limits);
        let first = [limiter.acquire(ip(1)), limiter.acquire(ip(1))];
        assert!(first.iter().all(Option::is_some));
        assert!(limiter.acquire(ip(1)).is_none(), "an instance's limit");
        let second = limiter.acquire(ip(2));
        assert!(second.is_some());
        assert!(limiter.acquire(ip(2)).is_none(), "the project's limit");
        let other = limiter.acquire(ip(3));
        assert!(other.is_some());
        assert!(limiter.acquire(ip(3)).is_none(), "the limit of all");
        // What was taken is given back to who took it, also once the address
        // is another project's.
        owners.set(HashMap::from([of("b", 1)]));
        drop((first, second, other));
        let open = limiter.open();
        assert!(open.clients.is_empty() && open.projects.is_empty());
    }

    /// Against the model in `proofs/Ownlab/Limiter.lean`.
    #[test]
    fn slots_match_the_model() {
        let number = |s: &str| s.parse::<usize>().unwrap();
        let mut limiter = None;
        let mut slots: Vec<(&str, &str, Slot)> = Vec::new();
        for line in include_str!("../testdata/limiter.txt").lines().skip(2) {
            let words: Vec<&str> = line.split_whitespace().collect();
            if let ["limiter", total, per_project, per_client] = words[..] {
                slots.clear();
                let limits = Limits {
                    total: number(total),
                    per_project: number(per_project),
                    per_client: number(per_client),
                };
                limiter = Some(Limiter::new(&Owners::default(), limits));
                continue;
            }
            let limiter = limiter.as_ref().unwrap();
            let (clients, projects) = match words[..] {
                ["acquire", client, project, "=", ok, clients, projects] => {
                    let of = Some(Arc::from(project));
                    let slot = limiter.acquire_as(ip(client.parse().unwrap()), of);
                    assert_eq!(slot.is_some().to_string(), ok, "{line}");
                    slots.extend(slot.map(|s| (client, project, s)));
                    (clients, projects)
                }
                ["drop", client, project, "=", clients, projects] => {
                    let mut all = slots.iter();
                    let i = all.position(|(c, p, _)| (*c, *p) == (client, project));
                    slots.swap_remove(i.unwrap());
                    (clients, projects)
                }
                _ => unreachable!("{line}"),
            };
            let open = limiter.open();
            let kept = (open.clients.len(), open.projects.len());
            assert_eq!(kept, (number(clients), number(projects)), "{line}");
        }
    }
}
