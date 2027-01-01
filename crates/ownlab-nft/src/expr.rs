//! Rule expressions: the instructions of the kernel's packet filter VM.
//!
//! Values move through registers: `Reg(1)` and the numbers above it are
//! 128-bit registers, `Reg(9)` upwards the 32-bit words inside them
//! (register 9 is the second word of register 1).

use crate::wire::Attrs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reg(pub(crate) u32);

impl Reg {
    pub(crate) const FIRST: Reg = Reg(1);

    /// The register `bytes` bytes (a multiple of four) after the first:
    /// the 128-bit register where one starts, the 32-bit word otherwise.
    pub(crate) fn at(bytes: usize) -> Reg {
        let bytes = u32::try_from(bytes).expect("small");
        if bytes.is_multiple_of(16) {
            Reg(1 + bytes / 16)
        } else {
            Reg(8 + bytes / 4)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MetaKey {
    /// The ethertype (`meta protocol`).
    Protocol = 1,
    Mark = 3,
    Iifname = 6,
    Oifname = 7,
    Nfproto = 15,
    L4proto = 16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PayloadBase {
    Network = 1,
    Transport = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmpOp {
    Eq = 0,
    Neq = 1,
}

/// What to read of a packet's connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CtKey {
    State = 0,
    Direction = 1,
    Mark = 3,
}

/// What a rule does with a packet it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Drop = 0,
    Accept = 1,
}

/// How a rule refuses a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// A TCP reset (for TCP packets).
    TcpReset,
    /// An ICMP "administratively prohibited" unreachable, for any protocol.
    AdminProhibited,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Expr {
    MetaLoad {
        key: MetaKey,
        dest: Reg,
    },
    MetaSet {
        key: MetaKey,
        src: Reg,
    },
    Cmp {
        src: Reg,
        op: CmpOp,
        data: Vec<u8>,
    },
    Payload {
        base: PayloadBase,
        offset: u32,
        len: u32,
        dest: Reg,
    },
    Bitwise {
        reg: Reg,
        len: u32,
        mask: Vec<u8>,
    },
    Ct {
        key: CtKey,
        dest: Reg,
    },
    CtSet {
        key: CtKey,
        src: Reg,
    },
    /// Count the connection under the key in `key`, and go on with the rule
    /// if that makes more than `limit` of them (`add @set { … ct count over
    /// … }`).
    ConnectionsOver {
        set: String,
        set_id: u32,
        key: Reg,
        limit: u32,
    },
    Lookup {
        set: String,
        set_id: u32,
        src: Reg,
        invert: bool,
    },
    Load {
        dest: Reg,
        data: Vec<u8>,
    },
    Verdict(Verdict),
    Counter,
    /// Send from the address of the interface the packet leaves by.
    Masquerade,
    Reject(Reject),
    /// Hold the packet for whoever listens on this queue.
    Queue(u16),
    SocketTransparent {
        dest: Reg,
    },
    /// `family` is `NFPROTO_IPV4` (2) or `NFPROTO_IPV6` (10).
    Tproxy {
        family: u32,
        addr: Reg,
        port: Reg,
    },
}

fn data(a: &mut Attrs, ty: u16, value: &[u8]) {
    a.nest(ty, |d| {
        d.bytes(1, value);
    });
}

/// Writes an expression's attributes.
type Body<'a> = Box<dyn FnOnce(&mut Attrs) + 'a>;

impl Expr {
    /// Write this expression as one element of a rule's expression list.
    pub(crate) fn encode(&self, list: &mut Attrs) {
        let (name, body): (&str, Body<'_>) = match self {
            Self::MetaLoad { key, dest } => (
                "meta",
                Box::new(move |a| {
                    a.be32(2, *key as u32).be32(1, dest.0);
                }),
            ),
            Self::MetaSet { key, src } => (
                "meta",
                Box::new(move |a| {
                    a.be32(2, *key as u32).be32(3, src.0);
                }),
            ),
            Self::Cmp {
                src,
                op,
                data: value,
            } => (
                "cmp",
                Box::new(move |a| {
                    a.be32(1, src.0).be32(2, *op as u32);
                    data(a, 3, value);
                }),
            ),
            Self::Payload {
                base,
                offset,
                len,
                dest,
            } => (
                "payload",
                Box::new(move |a| {
                    a.be32(1, dest.0)
                        .be32(2, *base as u32)
                        .be32(3, *offset)
                        .be32(4, *len);
                }),
            ),
            Self::Bitwise { reg, len, mask } => (
                "bitwise",
                Box::new(move |a| {
                    a.be32(1, reg.0).be32(2, reg.0).be32(3, *len);
                    data(a, 4, mask);
                    data(a, 5, &vec![0; mask.len()]);
                }),
            ),
            Self::Ct { key, dest } => (
                "ct",
                Box::new(move |a| {
                    a.be32(2, *key as u32).be32(1, dest.0);
                }),
            ),
            Self::CtSet { key, src } => (
                "ct",
                Box::new(move |a| {
                    a.be32(2, *key as u32).be32(4, src.0);
                }),
            ),
            Self::ConnectionsOver {
                set,
                set_id,
                key,
                limit,
            } => (
                "dynset",
                Box::new(move |a| {
                    // `NFT_DYNSET_OP_ADD`, with an expression for each key.
                    a.string(1, set).be32(2, *set_id).be32(3, 0).be32(4, key.0);
                    a.nest(7, |e| {
                        e.string(1, "connlimit").nest(2, |c| {
                            // `NFT_CONNLIMIT_F_INV`: over, not up to.
                            c.be32(1, *limit).be32(2, 1);
                        });
                    });
                }),
            ),
            Self::Lookup {
                set,
                set_id,
                src,
                invert,
            } => (
                "lookup",
                Box::new(move |a| {
                    a.string(1, set).be32(2, src.0).be32(4, *set_id);
                    if *invert {
                        a.be32(5, 1);
                    }
                }),
            ),
            Self::Load { dest, data: value } => (
                "immediate",
                Box::new(move |a| {
                    a.be32(1, dest.0);
                    data(a, 2, value);
                }),
            ),
            Self::Verdict(v) => (
                "immediate",
                Box::new(move |a| {
                    // Register 0 is the verdict.
                    a.be32(1, 0).nest(2, |d| {
                        d.nest(2, |verdict| {
                            verdict.be32(1, *v as u32);
                        });
                    });
                }),
            ),
            Self::Counter => ("counter", Box::new(|_| {})),
            Self::Masquerade => ("masq", Box::new(|_| {})),
            Self::Reject(r) => (
                "reject",
                Box::new(move |a| {
                    // `NFT_REJECT_TCP_RST`, or `NFT_REJECT_ICMPX_UNREACH`
                    // with `NFT_REJECT_ICMPX_ADMIN_PROHIBITED`.
                    let (ty, code) = match r {
                        Reject::TcpReset => (1, 0),
                        Reject::AdminProhibited => (2, 3),
                    };
                    a.be32(1, ty).bytes(2, &[code]);
                }),
            ),
            Self::Queue(num) => (
                "queue",
                Box::new(move |a| {
                    // One queue, starting at `num`.
                    a.bytes(1, &num.to_be_bytes()).bytes(2, &1u16.to_be_bytes());
                }),
            ),
            Self::SocketTransparent { dest } => (
                "socket",
                Box::new(move |a| {
                    // `NFT_SOCKET_TRANSPARENT`, at the socket's own level.
                    a.be32(1, 0).be32(2, dest.0).be32(3, 0);
                }),
            ),
            Self::Tproxy { family, addr, port } => (
                "tproxy",
                Box::new(move |a| {
                    a.be32(1, *family).be32(2, addr.0).be32(3, port.0);
                }),
            ),
        };
        list.nest(1, |elem| {
            elem.string(1, name);
            if !matches!(self, Self::Counter | Self::Masquerade) {
                elem.nest(2, body);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_address_consecutive_words() {
        // Four 32-bit fields: register 1, then the words 9, 10, 11.
        let regs: Vec<u32> = [0, 4, 8, 12].map(|b| Reg::at(b).0).into();
        assert_eq!(regs, [1, 9, 10, 11]);
        // A 16-byte field, then a word: registers 1 and 2.
        assert_eq!([Reg::at(0).0, Reg::at(16).0], [1, 2]);
    }
}
