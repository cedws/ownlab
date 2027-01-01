//! Packets a rule hands to this process to decide on (`NFQUEUE`).
//!
//! [`Rule::queue`](crate::Rule::queue) holds the packets it matches in the
//! kernel until someone listening on that queue says what becomes of them.
//! With nobody listening they are dropped.

use std::io::{Error, ErrorKind, Result};

use netlink_sys::protocols::NETLINK_NETFILTER;
use netlink_sys::{Socket, SocketAddr};

use crate::wire::{Attrs, NLM_F_ACK, NLM_F_REQUEST};

/// `NFNL_SUBSYS_QUEUE`.
const SUBSYS_QUEUE: u16 = 3;
/// `enum nfqnl_msg_types`.
const MSG_PACKET: u16 = 0;
const MSG_VERDICT: u16 = 1;
const MSG_CONFIG: u16 = 2;
/// How much of each packet to look at: its headers. The kernel keeps the
/// rest, and passes on all of it.
const COPY: u32 = 128;

/// A queue this process decides for, in the network namespace of the thread
/// that opened it. Closing it drops what it still holds.
#[derive(Debug)]
pub struct Queue {
    socket: Socket,
    num: u16,
}

/// A packet waiting for a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub id: u32,
    /// Its first bytes, from the IP header.
    pub head: Vec<u8>,
}

/// What becomes of a held packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Accept,
    Drop,
    /// Go through the chain that held it again, now with a mark: a rule can
    /// refuse it with an answer, which a queue can't.
    Repeat {
        mark: u32,
    },
}

impl Queue {
    /// Listen on queue `num`; fails if someone else does.
    pub fn open(num: u16) -> Result<Self> {
        let mut socket = Socket::new(NETLINK_NETFILTER)?;
        socket.bind_auto()?;
        let queue = Self { socket, num };
        // `NFQNL_CFG_CMD_BIND`, for any protocol family, and
        // `NFQNL_COPY_PACKET`.
        let mut params = COPY.to_be_bytes().to_vec();
        params.push(2);
        let mut a = Attrs::default();
        a.bytes(1, &[1, 0, 0, 0]).bytes(2, &params);
        queue.send(MSG_CONFIG, NLM_F_ACK, &a)?;
        let mut early = Vec::new();
        loop {
            let (packet, _) = queue.socket.recv_from_full()?;
            early.extend(held_in(&packet));
            match crate::answers_in(&packet).first() {
                Some((0, ..)) => break,
                Some((errno, ..)) => return Err(Error::from_raw_os_error(*errno)),
                None => {}
            }
        }
        // Packets that came before the answer: their senders try again.
        for held in early {
            queue.decide(held.id, Decision::Drop)?;
        }
        Ok(queue)
    }

    fn send(&self, ty: u16, flags: u16, attrs: &Attrs) -> Result<()> {
        let wire = crate::wire::message(
            (SUBSYS_QUEUE << 8) | ty,
            NLM_F_REQUEST | flags,
            self.num,
            attrs,
        );
        let sent = self.socket.send_to(&wire, &SocketAddr::new(0, 0), 0)?;
        if sent == wire.len() {
            Ok(())
        } else {
            Err(ErrorKind::WriteZero.into())
        }
    }

    /// Wait for packets. Blocks.
    pub fn recv(&self) -> Result<Vec<Held>> {
        Ok(held_in(&self.socket.recv_from_full()?.0))
    }

    pub fn decide(&self, id: u32, decision: Decision) -> Result<()> {
        // `NF_ACCEPT`, `NF_DROP`, and `NF_REPEAT`.
        let (verdict, mark) = match decision {
            Decision::Accept => (1u32, None),
            Decision::Drop => (0, None),
            Decision::Repeat { mark } => (4, Some(mark)),
        };
        let mut value = verdict.to_be_bytes().to_vec();
        value.extend_from_slice(&id.to_be_bytes());
        let mut a = Attrs::default();
        a.bytes(2, &value);
        if let Some(mark) = mark {
            a.be32(3, mark);
        }
        self.send(MSG_VERDICT, 0, &a)
    }
}

/// The packets in what the kernel sent.
fn held_in(mut data: &[u8]) -> Vec<Held> {
    let mut out = Vec::new();
    while let Some((packet, rest)) = next_message(data) {
        if let Some((id, head)) = packet {
            out.push(Held {
                id,
                head: head.to_vec(),
            });
        }
        data = rest;
    }
    out
}

/// The packet in the first message of `data` (its id and first bytes), if it
/// has one, and what follows the message. `None`: no more messages.
#[allow(clippy::type_complexity)] // said above
fn next_message(data: &[u8]) -> Option<(Option<(u32, &[u8])>, &[u8])> {
    if data.len() < 20 {
        return None;
    }
    let len = u32::from_ne_bytes(data[..4].try_into().expect("4 bytes")) as usize;
    let ty = u16::from_ne_bytes([data[4], data[5]]);
    if len < 20 || len > data.len() {
        return None;
    }
    let (mut id, mut head) = (None, &[][..]);
    if ty == (SUBSYS_QUEUE << 8) | MSG_PACKET {
        for (ty, value) in crate::wire::attributes(&data[20..len]) {
            match ty {
                // The packet's header starts with its id.
                1 => {
                    id = value
                        .get(..4)
                        .map(|b| u32::from_be_bytes(b.try_into().expect("4 bytes")));
                }
                10 => head = value,
                _ => {}
            }
        }
    }
    let rest = data.get(len.next_multiple_of(4)..).unwrap_or(&[]);
    Some((id.map(|id| (id, head)), rest))
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`).
#[cfg(kani)]
mod verified {
    use super::*;

    /// No message of up to 64 bytes, whatever it says, makes reading it
    /// panic or go on forever: each step leaves at least 20 bytes less.
    #[kani::proof]
    #[kani::unwind(13)]
    fn messages_are_read() {
        let data: [u8; 64] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= data.len());
        if let Some((packet, rest)) = next_message(&data[..len]) {
            assert!(rest.len() + 20 <= len);
            assert!(packet.is_none_or(|(_, head)| head.len() + 20 < len));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_are_read() {
        let mut a = Attrs::default();
        a.bytes(1, &[0, 0, 0, 7, 0x86, 0xdd, 2]).bytes(10, b"head!");
        let one = crate::wire::message(SUBSYS_QUEUE << 8, 0, 5, &a);
        let mut two = one.clone();
        two.extend_from_slice(&one);
        let held = Held {
            id: 7,
            head: b"head!".to_vec(),
        };
        assert_eq!(held_in(&two), [held.clone(), held]);
        assert_eq!(held_in(&one[..one.len() - 4]), []);
    }

    /// The model is `proofs/Ownlab/Edges.lean`.
    #[test]
    fn packets_are_read_as_the_model_says() {
        let hex = |s: &str| -> Vec<u8> {
            let digits = s.as_bytes().chunks(2);
            digits
                .map(|d| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap())
                .collect()
        };
        let vectors = include_str!("../testdata/held.txt").lines().skip(2);
        // Numbers are in the machine's order, which is the model's here.
        for line in vectors.filter(|_| cfg!(target_endian = "little")) {
            let (data, want) = line.split_once(' ').unwrap();
            let want = want.split(',').filter(|w| *w != "none").map(|w| {
                let (id, head) = w.split_once(':').unwrap();
                Held {
                    id: id.parse().unwrap(),
                    head: hex(head),
                }
            });
            assert_eq!(held_in(&hex(data)), want.collect::<Vec<_>>(), "{line}");
        }
    }
}
