//! A typed `nf_tables` client.
//!
//! Rulesets are built from tables, chains, sets and [`Rule`]s and sent to the
//! kernel as netlink messages, as one transaction: there is no `nft` process
//! and no script to get wrong. Only what ownlab's policy needs is modelled,
//! not `nf_tables` as a whole.
//!
//! ```no_run
//! use ownlab_nft::{BaseChain, Family, Hook, Interface, Nft, Rule, Ruleset, Verdict};
//!
//! let mut table = Ruleset::replace(Family::Inet, "example");
//! table.chain("input", Some(BaseChain::new(Hook::Input, 0, Verdict::Accept)));
//! table.rule(
//!     "input",
//!     &Rule::new(Family::Inet).iif(Interface::Is("eth0")).count().drop(),
//! );
//! Nft::new()?.apply(&table.into_batch())?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod expr;
mod queue;
mod rule;
mod set;
mod wire;

use std::sync::{Mutex, PoisonError};

use netlink_sys::protocols::NETLINK_NETFILTER;
use netlink_sys::{Socket, SocketAddr};

pub use expr::{Reject, Verdict};
pub use queue::{Decision, Held, Queue};
pub use rule::{CtState, Field, Interface, L4Proto, Rule};
pub use set::{Element, KeyType, SetSpec, Value, put_elements, ranges, ranges6};
pub use wire::Batch;

use wire::{MsgType, NLM_F_APPEND, NLM_F_CREATE};

/// The protocol family a table sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// IPv4 and IPv6 (`inet`).
    Inet,
    /// IPv4 only (`ip`).
    Ip,
}

impl Family {
    pub(crate) fn nfproto(self) -> u8 {
        match self {
            Self::Inet => 1,
            Self::Ip => 2,
        }
    }
}

/// Where in a packet's path a base chain sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hook {
    Prerouting = 0,
    Input = 1,
    Forward = 2,
    Postrouting = 4,
}

/// A chain attached to a hook, which packets enter on their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseChain {
    hook: Hook,
    priority: i32,
    policy: Verdict,
    nat: bool,
}

impl BaseChain {
    /// A filter chain on `hook`; lower `priority` runs earlier (`raw` is
    /// -300, `mangle` -150, `filter` 0). Packets no rule decides get
    /// `policy`.
    pub fn new(hook: Hook, priority: i32, policy: Verdict) -> Self {
        Self {
            hook,
            priority,
            policy,
            nat: false,
        }
    }

    /// A chain that translates source addresses: it sees the first packet of
    /// each connection, as it leaves.
    pub fn source_nat() -> Self {
        Self {
            hook: Hook::Postrouting,
            priority: 100,
            policy: Verdict::Accept,
            nat: true,
        }
    }
}

/// A set a rule can look packets up in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetRef {
    name: String,
    id: u32,
}

/// A table being built. Sets, chains and rules are added in the order the
/// kernel needs them: define what a rule uses before the rule.
#[derive(Debug)]
pub struct Ruleset {
    family: Family,
    table: String,
    batch: Batch,
    next_set_id: u32,
}

impl Ruleset {
    /// A table that replaces any of the same name, all at once.
    pub fn replace(family: Family, table: &str) -> Self {
        let mut batch = Batch::new();
        let nfproto = family.nfproto();
        // Creating the table first makes deleting it work whether or not it
        // exists, on any kernel.
        for ty in [MsgType::NewTable, MsgType::DelTable, MsgType::NewTable] {
            let flags = if ty == MsgType::NewTable {
                NLM_F_CREATE
            } else {
                0
            };
            batch.message(ty, nfproto, flags, |a| {
                a.string(1, table);
            });
        }
        Self {
            family,
            table: table.to_owned(),
            batch,
            next_set_id: 0,
        }
    }

    /// Add a chain; with `base`, packets enter it from a hook.
    pub fn chain(&mut self, name: &str, base: Option<BaseChain>) {
        let table = self.table.clone();
        self.batch.message(
            MsgType::NewChain,
            self.family.nfproto(),
            NLM_F_CREATE,
            |a| {
                a.string(1, &table).string(3, name);
                if let Some(base) = base {
                    a.be32(5, base.policy as u32)
                        .string(7, if base.nat { "nat" } else { "filter" })
                        .nest(4, |h| {
                            h.be32(1, base.hook as u32)
                                // The kernel reads the priority as signed.
                                .be32(2, u32::from_be_bytes(base.priority.to_be_bytes()));
                        });
                }
            },
        );
    }

    /// Add a set with its first elements.
    pub fn set(&mut self, spec: &SetSpec, elements: &[Element]) -> SetRef {
        self.next_set_id += 1;
        let id = self.next_set_id;
        let table = self.table.clone();
        self.batch
            .message(MsgType::NewSet, self.family.nfproto(), NLM_F_CREATE, |a| {
                spec.encode(a, &table, id);
            });
        set::change_elements(
            &mut self.batch,
            MsgType::NewSetElem,
            self.family,
            &table,
            &spec.name,
            Some(id),
            elements,
        );
        SetRef {
            name: spec.name.clone(),
            id,
        }
    }

    /// Append a rule to a chain.
    pub fn rule(&mut self, chain: &str, rule: &Rule) {
        let table = self.table.clone();
        self.batch.message(
            MsgType::NewRule,
            self.family.nfproto(),
            NLM_F_CREATE | NLM_F_APPEND,
            |a| {
                a.string(1, &table).string(2, chain).nest(4, |list| {
                    for e in &rule.exprs {
                        e.encode(list);
                    }
                });
            },
        );
    }

    pub fn into_batch(self) -> Batch {
        self.batch
    }
}

/// Why the kernel refused a batch.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("netlink: {0}")]
    Io(#[from] std::io::Error),
    /// The kernel rejected message number `message` (from 1) of the batch.
    #[error("nf_tables rejected message {message}: {}", describe(*.errno, .detail.as_ref()))]
    Rejected {
        message: usize,
        errno: i32,
        detail: Option<String>,
    },
}

fn describe(errno: i32, detail: Option<&String>) -> String {
    let os = std::io::Error::from_raw_os_error(errno);
    match detail {
        Some(d) => format!("{d} ({os})"),
        None => os.to_string(),
    }
}

impl Error {
    /// The `errno` if the kernel gave one.
    pub fn errno(&self) -> Option<i32> {
        match self {
            Self::Rejected { errno, .. } => Some(*errno),
            Self::Io(e) => e.raw_os_error(),
        }
    }
}

/// A connection to `nf_tables` in the network namespace of the thread that
/// opened it.
#[derive(Debug)]
pub struct Nft {
    socket: Mutex<Socket>,
}

const NLMSG_ERROR: u16 = 2;
/// Part of an error message's original request was left out.
const NLM_F_CAPPED: u16 = 0x100;
/// An error message has attributes after the request.
const NLM_F_ACK_TLVS: u16 = 0x200;
/// `NLMSGERR_ATTR_MSG`.
const NLMSGERR_ATTR_MSG: u16 = 1;

impl Nft {
    pub fn new() -> Result<Self, Error> {
        let mut socket = Socket::new(NETLINK_NETFILTER)?;
        socket.bind_auto()?;
        socket.set_ext_ack(true)?;
        // The kernel handles a batch before `send` returns and has queued
        // its answers by then, so reading never has to wait.
        socket.set_non_blocking(true)?;
        Ok(Self {
            socket: Mutex::new(socket),
        })
    }

    /// Apply `batch` as one transaction: all of it, or none.
    pub fn apply(&self, batch: &Batch) -> Result<(), Error> {
        if batch.is_empty() {
            return Ok(());
        }
        let socket = self.socket.lock().unwrap_or_else(PoisonError::into_inner);
        let kernel = SocketAddr::new(0, 0);
        let wire = batch.encode();
        let sent = socket.send_to(&wire, &kernel, 0)?;
        if sent != wire.len() {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
        }
        let mut first_error = None;
        let mut answers = 0;
        loop {
            let packet = match socket.recv_from_full() {
                Ok((packet, _)) => packet,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            };
            for (errno, seq, detail) in answers_in(&packet) {
                answers += 1;
                if errno != 0 && first_error.is_none() {
                    first_error = Some(Error::Rejected {
                        // Sequence numbers count messages from 1.
                        message: seq as usize,
                        errno,
                        detail,
                    });
                }
            }
        }
        match first_error {
            Some(e) => Err(e),
            None if answers < batch.acks => Err(std::io::Error::other(format!(
                "the kernel acknowledged {answers} of {} messages",
                batch.acks
            ))
            .into()),
            None => Ok(()),
        }
    }
}

/// The error messages (acknowledgements, `errno` 0, included) in a packet
/// from the kernel: (`errno`, sequence number, the kernel's explanation).
fn answers_in(mut packet: &[u8]) -> Vec<(i32, u32, Option<String>)> {
    let mut out = Vec::new();
    while let Some((answer, rest)) = next_answer(packet) {
        out.extend(answer.map(|(errno, seq, attrs)| (errno, seq, extack_message(attrs))));
        packet = rest;
    }
    out
}

/// The answer in the first message of `packet` (`errno`, sequence number,
/// attributes), if it is one, and what follows the message. `None`: no more
/// messages.
#[allow(clippy::type_complexity)] // said above
fn next_answer(packet: &[u8]) -> Option<(Option<(i32, u32, &[u8])>, &[u8])> {
    let u32_at = |o: usize| u32::from_ne_bytes(packet[o..o + 4].try_into().expect("4 bytes"));
    let u16_at = |o: usize| u16::from_ne_bytes(packet[o..o + 2].try_into().expect("2 bytes"));
    if packet.len() < 16 {
        return None;
    }
    let len = u32_at(0) as usize;
    if len < 16 || len > packet.len() {
        return None;
    }
    let mut answer = None;
    if u16_at(4) == NLMSG_ERROR && len >= 36 {
        let flags = u16_at(6);
        let errno = u32_at(16).cast_signed().wrapping_neg();
        let mut attrs = &[][..];
        if flags & NLM_F_ACK_TLVS != 0 {
            // The attributes follow the request that failed, which is
            // included whole unless the kernel capped it to its header.
            let request = if flags & NLM_F_CAPPED != 0 {
                16
            } else {
                u32_at(20) as usize
            };
            attrs = packet.get(20 + request..len).unwrap_or(&[]);
        }
        answer = Some((errno, u32_at(8), attrs));
    }
    let rest = packet.get(len.next_multiple_of(4)..).unwrap_or(&[]);
    Some((answer, rest))
}

fn extack_message(mut attrs: &[u8]) -> Option<String> {
    while attrs.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
        let ty = u16::from_ne_bytes([attrs[2], attrs[3]]) & 0x3fff;
        if len < 4 || len > attrs.len() {
            break;
        }
        if ty == NLMSGERR_ATTR_MSG {
            let text = &attrs[4..len];
            let text = text.strip_suffix(&[0]).unwrap_or(text);
            return Some(String::from_utf8_lossy(text).into_owned());
        }
        attrs = attrs.get(len.next_multiple_of(4)..).unwrap_or(&[]);
    }
    None
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`).
#[cfg(kani)]
mod verified {
    use super::*;

    /// No packet of up to 64 bytes, whatever it says, makes reading the
    /// kernel's answers panic or go on forever: each step leaves at least 16
    /// bytes less.
    #[kani::proof]
    fn answers_are_read() {
        let packet: [u8; 64] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= packet.len());
        if let Some((answer, rest)) = next_answer(&packet[..len]) {
            assert!(rest.len() + 16 <= len);
            assert!(answer.is_none_or(|(_, _, attrs)| attrs.len() + 20 <= len));
        }
    }

    /// Nor does any explanation in them, of up to 16 bytes.
    #[kani::proof]
    #[kani::unwind(18)]
    #[kani::stub(std::string::String::from_utf8_lossy, some_text)]
    fn explanations_are_read() {
        let attrs: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= attrs.len());
        let _ = extack_message(&attrs[..len]);
    }

    /// The standard library's own business.
    fn some_text(_: &[u8]) -> std::borrow::Cow<'_, str> {
        "".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_carry_the_kernels_explanation() {
        // An error answer: header, errno -22, the failed request's header,
        // then an extended ack message.
        let mut p = Vec::new();
        let msg = b"Could not process rule\0\0";
        let len = 16 + 4 + 16 + 4 + msg.len() - 1; // the message is padded
        p.extend_from_slice(&u32::try_from(len).unwrap().to_ne_bytes());
        p.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        p.extend_from_slice(&NLM_F_ACK_TLVS.to_ne_bytes());
        p.extend_from_slice(&7u32.to_ne_bytes());
        p.extend_from_slice(&0u32.to_ne_bytes());
        p.extend_from_slice(&(-22i32).to_ne_bytes());
        p.extend_from_slice(&16u32.to_ne_bytes()); // the request's length
        p.extend_from_slice(&[0; 12]);
        p.extend_from_slice(&u16::try_from(4 + 22 + 1 - 1).unwrap().to_ne_bytes());
        p.extend_from_slice(&NLMSGERR_ATTR_MSG.to_ne_bytes());
        p.extend_from_slice(&msg[..msg.len() - 1]);
        let got = answers_in(&p);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].0, got[0].1), (22, 7));
        assert_eq!(got[0].2.as_deref(), Some("Could not process rule"));
    }
}
