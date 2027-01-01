//! Deciding on each connection between the tailnet and instances.
//!
//! The firewall holds the first packet of a connection either way, and asks
//! here whether it may be made. A flow that may goes into a timed set, and
//! the kernel handles its packets on its own until that expires; then the
//! next one is held and asked about again. So access that was taken away ends
//! within that time, for open connections too.
//!
//! While nobody is deciding, nobody new connects.

use std::future::Future;
use std::io::ErrorKind;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use ownlab_nft::{Decision, Queue};

use crate::firewall::{FROM_TAILNET_QUEUE, Firewall, Proto, REFUSED_MARK, TO_TAILNET_QUEUE};
use crate::limit::{Limiter, Limits};

/// Decisions being made at once, for each direction; packets past that are
/// dropped, and their senders try again.
const DECISIONS: Limits = Limits {
    total: 1024,
    per_project: 256,
    per_client: 128,
};

/// Which way a connection is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From a device on the tailnet to an instance.
    In,
    /// From an instance to a device on the tailnet.
    Out,
}

/// A connection someone wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flow {
    pub direction: Direction,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub proto: Proto,
    pub port: u16,
}

impl Flow {
    /// The instance's address.
    fn instance(&self) -> Ipv6Addr {
        match self.direction {
            Direction::In => self.dst,
            Direction::Out => self.src,
        }
    }

    /// Of a packet, from its IPv6 header on. Packets with extension headers
    /// aren't understood.
    fn of(direction: Direction, packet: &[u8]) -> Option<Self> {
        let addr = |at: usize| {
            let octets: [u8; 16] = packet.get(at..at + 16)?.try_into().ok()?;
            Some(Ipv6Addr::from(octets))
        };
        if packet.first()? >> 4 != 6 {
            return None;
        }
        Some(Self {
            direction,
            src: addr(8)?,
            dst: addr(24)?,
            proto: match packet.get(6)? {
                6 => Proto::Tcp,
                17 => Proto::Udp,
                _ => return None,
            },
            port: u16::from_be_bytes([*packet.get(42)?, *packet.get(43)?]),
        })
    }
}

/// Have `decide` say which connections may be made, asking again every
/// `recheck` while one is in use.
pub fn start<F, Fut>(firewall: &Firewall, recheck: Duration, decide: F) -> Result<()>
where
    F: Fn(Flow) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    let decide = Arc::new(decide);
    for (direction, num) in [
        (Direction::In, FROM_TAILNET_QUEUE),
        (Direction::Out, TO_TAILNET_QUEUE),
    ] {
        let queue = Queue::open(num).context("opening a packet queue")?;
        let held = HeldPackets {
            direction,
            queue: Arc::new(queue),
            firewall: firewall.clone(),
            recheck,
            slots: Limiter::new(firewall.owners(), DECISIONS),
            runtime: tokio::runtime::Handle::current(),
        };
        let decide = Arc::clone(&decide);
        std::thread::Builder::new()
            .name(format!("tailnet-{direction:?}").to_lowercase())
            .spawn(move || held.run(&decide))
            .context("starting a packet queue's thread")?;
    }
    Ok(())
}

struct HeldPackets {
    direction: Direction,
    queue: Arc<Queue>,
    firewall: Firewall,
    recheck: Duration,
    slots: Arc<Limiter>,
    runtime: tokio::runtime::Handle,
}

fn answer(queue: &Queue, id: u32, decision: Decision) {
    if let Err(e) = queue.decide(id, decision) {
        tracing::warn!("tailnet: deciding on a packet: {e}");
    }
}

impl HeldPackets {
    /// Hand each packet to a task of its own, so that one that takes long
    /// doesn't hold up the others.
    fn run<F, Fut>(&self, decide: &Arc<F>)
    where
        F: Fn(Flow) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        loop {
            let packets = match self.queue.recv() {
                Ok(p) => p,
                // It lost some because we were slow: they come again.
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => continue,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    tracing::error!("tailnet: reading held packets: {e}; nobody can connect");
                    return;
                }
            };
            for p in packets {
                let flow = Flow::of(self.direction, &p.head);
                let slot = flow.and_then(|f| self.slots.acquire(f.instance().into()));
                let (Some(flow), Some(slot)) = (flow, slot) else {
                    answer(&self.queue, p.id, Decision::Drop);
                    continue;
                };
                let (queue, firewall) = (Arc::clone(&self.queue), self.firewall.clone());
                let (decide, recheck) = (Arc::clone(decide), self.recheck);
                self.runtime.spawn(async move {
                    let _slot = slot;
                    let key = (flow.src, flow.dst, flow.proto, flow.port);
                    let decision = if !decide(flow).await {
                        Decision::Repeat { mark: REFUSED_MARK }
                    } else if let Err(e) = firewall.allow_tailnet(key, recheck).await {
                        tracing::warn!("tailnet: {e:#}");
                        Decision::Drop
                    } else {
                        Decision::Accept
                    };
                    answer(&queue, p.id, decision);
                });
            }
        }
    }
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`).
#[cfg(kani)]
mod verified {
    use super::*;

    /// No packet makes reading it panic, and what is read is what is there.
    #[kani::proof]
    #[kani::unwind(18)]
    fn packets_are_read() {
        let buf: [u8; 48] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let flow = Flow::of(Direction::In, &buf[..len]);
        let understood = len >= 44 && buf[0] >> 4 == 6 && (buf[6] == 6 || buf[6] == 17);
        assert!(flow.is_some() == understood);
        if let Some(flow) = flow {
            assert!(flow.src.octets()[..] == buf[8..24]);
            assert!(flow.dst.octets()[..] == buf[24..40]);
            assert!((flow.proto == Proto::Tcp) == (buf[6] == 6));
            assert!(flow.port == u16::from_be_bytes([buf[42], buf[43]]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flows_are_read_off_packets() {
        let (src, dst): (Ipv6Addr, Ipv6Addr) =
            ("fd7a::2".parse().unwrap(), "fd00::2".parse().unwrap());
        let mut p = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
        p.extend(src.octets());
        p.extend(dst.octets());
        p.extend([0xc0, 0, 0, 80]);
        let flow = Flow {
            direction: Direction::In,
            src,
            dst,
            proto: Proto::Tcp,
            port: 80,
        };
        assert_eq!(Flow::of(Direction::In, &p), Some(flow));
        assert_eq!(Flow::of(Direction::In, &p[..42]), None);
        assert_eq!(Flow::of(Direction::In, &[]), None);
        // An extension header, and IPv4.
        p[6] = 0;
        assert_eq!(Flow::of(Direction::In, &p), None);
        p[0] = 0x45;
        assert_eq!(Flow::of(Direction::In, &p), None);
    }

    /// The model is `proofs/Ownlab/Dns.lean`.
    #[test]
    fn flows_match_the_model() {
        for line in include_str!("../testdata/flow.txt").lines().skip(2) {
            let (packet, expected) = line.split_once(" = ").unwrap();
            let packet: Vec<u8> = (0..packet.len() / 2)
                .map(|i| u8::from_str_radix(&packet[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            let expected = (expected != "none").then(|| {
                let words: Vec<&str> = expected.split(' ').collect();
                let (proto, port) = words[2].split_once(':').unwrap();
                Flow {
                    direction: Direction::In,
                    src: words[0].parse().unwrap(),
                    dst: words[1].parse().unwrap(),
                    proto: match proto {
                        "tcp" => Proto::Tcp,
                        _ => Proto::Udp,
                    },
                    port: port.parse().unwrap(),
                }
            });
            assert_eq!(Flow::of(Direction::In, &packet), expected, "{line}");
        }
    }
}
