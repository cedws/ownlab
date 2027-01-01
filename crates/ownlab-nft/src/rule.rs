//! Building rules out of matches and a verdict.

use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::expr::{CmpOp, CtKey, Expr, MetaKey, PayloadBase, Reg};
use crate::{Family, Reject, SetRef, Verdict};

/// A transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4Proto {
    Icmp = 1,
    Tcp = 6,
    Udp = 17,
    Icmpv6 = 58,
}

/// A packet field to look up in a set (several make a concatenated key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    InterfaceIn,
    InterfaceOut,
    SourceAddr,
    DestAddr,
    /// IPv6 addresses.
    SourceAddr6,
    DestAddr6,
    L4Proto,
    DestPort,
}

impl Field {
    /// Bytes the field takes in a key (padded to 32 bits).
    fn width(self) -> usize {
        match self {
            Self::InterfaceIn | Self::InterfaceOut | Self::SourceAddr6 | Self::DestAddr6 => 16,
            _ => 4,
        }
    }

    /// The `nfproto` the field needs the packet to be: 2 (IPv4) or 10
    /// (IPv6).
    fn nfproto(self) -> Option<u8> {
        match self {
            Self::SourceAddr | Self::DestAddr => Some(2),
            Self::SourceAddr6 | Self::DestAddr6 => Some(10),
            _ => None,
        }
    }

    fn load(self, dest: Reg) -> Expr {
        match self {
            Self::InterfaceIn => Expr::MetaLoad {
                key: MetaKey::Iifname,
                dest,
            },
            Self::InterfaceOut => Expr::MetaLoad {
                key: MetaKey::Oifname,
                dest,
            },
            Self::SourceAddr => Expr::Payload {
                base: PayloadBase::Network,
                offset: 12,
                len: 4,
                dest,
            },
            Self::DestAddr => Expr::Payload {
                base: PayloadBase::Network,
                offset: 16,
                len: 4,
                dest,
            },
            Self::SourceAddr6 => Expr::Payload {
                base: PayloadBase::Network,
                offset: 8,
                len: 16,
                dest,
            },
            Self::DestAddr6 => Expr::Payload {
                base: PayloadBase::Network,
                offset: 24,
                len: 16,
                dest,
            },
            Self::L4Proto => Expr::MetaLoad {
                key: MetaKey::L4proto,
                dest,
            },
            Self::DestPort => Expr::Payload {
                base: PayloadBase::Transport,
                offset: 2,
                len: 2,
                dest,
            },
        }
    }
}

/// How a rule matches an interface name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interface<'a> {
    Is(&'a str),
    /// Any name starting with this (`nft`'s `"ti*"`).
    Prefix(&'a str),
    IsNot(&'a str),
    NotPrefix(&'a str),
}

/// Connection states (`ct state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtState {
    New = 8,
    Invalid = 1,
    Established = 2,
    Related = 4,
}

/// A rule: matches, then actions; the first match that doesn't hold ends
/// the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    family: Family,
    pub(crate) exprs: Vec<Expr>,
    /// The protocol check (`meta nfproto`) an `inet` rule needs before
    /// reading IP headers has been added for this protocol.
    checked: Option<u8>,
}

impl Rule {
    pub fn new(family: Family) -> Self {
        Self {
            family,
            exprs: Vec::new(),
            checked: None,
        }
    }

    fn push(mut self, e: Expr) -> Self {
        self.exprs.push(e);
        self
    }

    fn cmp(self, key: MetaKey, op: CmpOp, data: Vec<u8>) -> Self {
        self.push(Expr::MetaLoad {
            key,
            dest: Reg::FIRST,
        })
        .push(Expr::Cmp {
            src: Reg::FIRST,
            op,
            data,
        })
    }

    /// Before IP header fields are read in a table that sees other
    /// protocols too, make sure the packet is IPv4 (`nfproto` 2) or IPv6
    /// (10).
    fn nfproto(mut self, proto: u8) -> Self {
        if self.family == Family::Inet && self.checked != Some(proto) {
            self.checked = Some(proto);
            self = self.cmp(MetaKey::Nfproto, CmpOp::Eq, vec![proto]);
        }
        self
    }

    fn ipv4(self) -> Self {
        self.nfproto(2)
    }

    fn interface(self, key: MetaKey, m: Interface<'_>) -> Self {
        let (op, name, prefix) = match m {
            Interface::Is(n) => (CmpOp::Eq, n, false),
            Interface::Prefix(n) => (CmpOp::Eq, n, true),
            Interface::IsNot(n) => (CmpOp::Neq, n, false),
            Interface::NotPrefix(n) => (CmpOp::Neq, n, true),
        };
        let mut data = name.as_bytes().to_vec();
        if !prefix {
            data.resize(16, 0);
        }
        self.cmp(key, op, data)
    }

    #[must_use]
    pub fn iif(self, m: Interface<'_>) -> Self {
        self.interface(MetaKey::Iifname, m)
    }

    #[must_use]
    pub fn oif(self, m: Interface<'_>) -> Self {
        self.interface(MetaKey::Oifname, m)
    }

    /// The packet is IPv6 (`meta nfproto ipv6`).
    #[must_use]
    pub fn ipv6(self) -> Self {
        self.nfproto(10)
    }

    /// The ethertype is IPv4 (`meta protocol ip`).
    #[must_use]
    pub fn ethertype_ipv4(self) -> Self {
        self.cmp(
            MetaKey::Protocol,
            CmpOp::Eq,
            0x0800u16.to_be_bytes().to_vec(),
        )
    }

    #[must_use]
    pub fn l4proto(self, proto: L4Proto) -> Self {
        self.cmp(MetaKey::L4proto, CmpOp::Eq, vec![proto as u8])
    }

    /// The destination port (`th dport`; check the protocol first).
    #[must_use]
    pub fn dest_port(self, port: u16) -> Self {
        self.push(Expr::Payload {
            base: PayloadBase::Transport,
            offset: 2,
            len: 2,
            dest: Reg::FIRST,
        })
        .push(Expr::Cmp {
            src: Reg::FIRST,
            op: CmpOp::Eq,
            data: port.to_be_bytes().to_vec(),
        })
    }

    /// An ICMP echo request (`icmp type echo-request`).
    #[must_use]
    pub fn icmp_echo_request(self) -> Self {
        self.ipv4()
            .l4proto(L4Proto::Icmp)
            .push(Expr::Payload {
                base: PayloadBase::Transport,
                offset: 0,
                len: 1,
                dest: Reg::FIRST,
            })
            .push(Expr::Cmp {
                src: Reg::FIRST,
                op: CmpOp::Eq,
                data: vec![8],
            })
    }

    /// An `ICMPv6` message of a type in `set` (`icmpv6 type @set`), a set
    /// of [`crate::KeyType::IcmpType`].
    #[must_use]
    pub fn icmpv6_type_in(self, set: &SetRef) -> Self {
        self.ipv6()
            .l4proto(L4Proto::Icmpv6)
            .push(Expr::Payload {
                base: PayloadBase::Transport,
                offset: 0,
                len: 1,
                dest: Reg::FIRST,
            })
            .push(Expr::Lookup {
                set: set.name.clone(),
                set_id: set.id,
                src: Reg::FIRST,
                invert: false,
            })
    }

    fn addr(self, offset: u32, op: CmpOp, net: IpNet) -> Self {
        let (mut me, offset, octets) = match net {
            IpNet::V4(n) => (self.ipv4(), offset, n.network().octets().to_vec()),
            IpNet::V6(n) => {
                // IPv6's addresses are at 8 and 24, not 12 and 16.
                let offset = if offset == 12 { 8 } else { 24 };
                (self.ipv6(), offset, n.network().octets().to_vec())
            }
        };
        let width = octets.len();
        let prefix = usize::from(net.prefix_len());
        let load = |len: u32| Expr::Payload {
            base: PayloadBase::Network,
            offset,
            len,
            dest: Reg::FIRST,
        };
        if prefix.is_multiple_of(8) && prefix > 0 {
            // Compare just the bytes the prefix covers.
            let bytes = prefix / 8;
            me = me
                .push(load(u32::try_from(bytes).expect("small")))
                .push(Expr::Cmp {
                    src: Reg::FIRST,
                    op,
                    data: octets[..bytes].to_vec(),
                });
        } else {
            let mask: Vec<u8> = (0..width)
                .map(|i| {
                    // The byte's high bits the prefix covers.
                    let bits = prefix.saturating_sub(i * 8).min(8);
                    if bits == 0 { 0 } else { 0xffu8 << (8 - bits) }
                })
                .collect();
            me = me
                .push(load(u32::try_from(width).expect("small")))
                .push(Expr::Bitwise {
                    reg: Reg::FIRST,
                    len: u32::try_from(width).expect("small"),
                    mask,
                })
                .push(Expr::Cmp {
                    src: Reg::FIRST,
                    op,
                    data: octets,
                });
        }
        me
    }

    /// The source address is in `net`.
    #[must_use]
    pub fn source(self, net: Ipv4Net) -> Self {
        self.addr(12, CmpOp::Eq, IpNet::V4(net))
    }

    /// The IPv6 source address is in `net`.
    #[must_use]
    pub fn source6(self, net: Ipv6Net) -> Self {
        self.addr(12, CmpOp::Eq, IpNet::V6(net))
    }

    /// The destination address is `ip`.
    #[must_use]
    pub fn dest(self, ip: Ipv4Addr) -> Self {
        self.addr(16, CmpOp::Eq, IpNet::V4(Ipv4Net::from(ip)))
    }

    /// The destination address is in `net`.
    #[must_use]
    pub fn dest_in(self, net: Ipv4Net) -> Self {
        self.addr(16, CmpOp::Eq, IpNet::V4(net))
    }

    /// The fields of the packet, as one key, are (or with `invert`, are
    /// not) in the set.
    #[must_use]
    pub fn lookup(mut self, fields: &[Field], set: &SetRef, invert: bool) -> Self {
        if let Some(proto) = fields.iter().find_map(|f| f.nfproto()) {
            self = self.nfproto(proto);
        }
        let mut offset = 0;
        for f in fields {
            self = self.push(f.load(Reg::at(offset)));
            offset += f.width();
        }
        self.push(Expr::Lookup {
            set: set.name.clone(),
            set_id: set.id,
            src: Reg::FIRST,
            invert,
        })
    }

    /// The connection is in one of the states (`ct state a,b`).
    #[must_use]
    pub fn ct_state(self, states: &[CtState]) -> Self {
        let mask = states.iter().fold(0u32, |m, s| m | *s as u32);
        self.push(Expr::Ct {
            key: CtKey::State,
            dest: Reg::FIRST,
        })
        .push(Expr::Bitwise {
            reg: Reg::FIRST,
            len: 4,
            // Connection states are in host byte order.
            mask: mask.to_ne_bytes().to_vec(),
        })
        .push(Expr::Cmp {
            src: Reg::FIRST,
            op: CmpOp::Neq,
            data: vec![0; 4],
        })
    }

    /// The packet comes from the side that didn't open the connection
    /// (`ct direction reply`).
    #[must_use]
    pub fn ct_reply(self) -> Self {
        self.push(Expr::Ct {
            key: CtKey::Direction,
            dest: Reg::FIRST,
        })
        .push(Expr::Cmp {
            src: Reg::FIRST,
            op: CmpOp::Eq,
            data: vec![1],
        })
    }

    /// The connection's mark is `mark`.
    #[must_use]
    pub fn ct_marked(self, mark: u32) -> Self {
        self.push(Expr::Ct {
            key: CtKey::Mark,
            dest: Reg::FIRST,
        })
        .push(Expr::Cmp {
            src: Reg::FIRST,
            op: CmpOp::Eq,
            data: mark.to_ne_bytes().to_vec(),
        })
    }

    /// Set the connection's mark.
    #[must_use]
    pub fn set_ct_mark(self, mark: u32) -> Self {
        self.push(Expr::Load {
            dest: Reg::FIRST,
            data: mark.to_ne_bytes().to_vec(),
        })
        .push(Expr::CtSet {
            key: CtKey::Mark,
            src: Reg::FIRST,
        })
    }

    /// Count the connection with the others from the same subnet, whose
    /// prefix is `mask`, in `set` (a [`dynamic`](crate::SetSpec::dynamic) one
    /// of addresses of that family). The rule goes on if there are more than
    /// `limit`.
    ///
    /// The kernel may count a connection twice if it gets here twice.
    #[must_use]
    pub fn connections_over(self, mask: IpAddr, set: &SetRef, limit: u32) -> Self {
        let (me, field, mask) = match mask {
            IpAddr::V4(m) => (self.ipv4(), Field::SourceAddr, m.octets().to_vec()),
            IpAddr::V6(m) => (self.ipv6(), Field::SourceAddr6, m.octets().to_vec()),
        };
        me.push(field.load(Reg::FIRST))
            .push(Expr::Bitwise {
                reg: Reg::FIRST,
                len: u32::try_from(mask.len()).expect("small"),
                mask,
            })
            .push(Expr::ConnectionsOver {
                set: set.name.clone(),
                set_id: set.id,
                key: Reg::FIRST,
                limit,
            })
    }

    /// There is a transparent socket for the packet (`socket transparent 1`).
    #[must_use]
    pub fn transparent_socket(self) -> Self {
        self.push(Expr::SocketTransparent { dest: Reg::FIRST })
            .push(Expr::Cmp {
                src: Reg::FIRST,
                op: CmpOp::Eq,
                data: vec![1],
            })
    }

    /// Set the packet's mark.
    #[must_use]
    pub fn set_mark(self, mark: u32) -> Self {
        self.push(Expr::Load {
            dest: Reg::FIRST,
            data: mark.to_ne_bytes().to_vec(),
        })
        .push(Expr::MetaSet {
            key: MetaKey::Mark,
            src: Reg::FIRST,
        })
    }

    /// Deliver the packet to a local socket at `addr:port` without
    /// rewriting it (`tproxy to`).
    #[must_use]
    pub fn tproxy(self, addr: IpAddr, port: u16) -> Self {
        let (family, data) = match addr {
            IpAddr::V4(a) => (2, a.octets().to_vec()),
            IpAddr::V6(a) => (10, a.octets().to_vec()),
        };
        // An `inet` rule has to say which family it diverts.
        let me = match addr {
            IpAddr::V4(_) => self.ipv4(),
            IpAddr::V6(_) => self.ipv6(),
        };
        me.push(Expr::Load { dest: Reg(1), data })
            .push(Expr::Load {
                dest: Reg(2),
                data: port.to_be_bytes().to_vec(),
            })
            .push(Expr::Tproxy {
                family,
                addr: Reg(1),
                port: Reg(2),
            })
    }

    /// Count the packets and bytes that get this far.
    #[must_use]
    pub fn count(self) -> Self {
        self.push(Expr::Counter)
    }

    #[must_use]
    pub fn reject(self, how: Reject) -> Self {
        self.push(Expr::Reject(how))
    }

    /// The packet has this mark, e.g. from
    /// [`Decision::Repeat`](crate::Decision::Repeat).
    #[must_use]
    pub fn marked(self, mark: u32) -> Self {
        // Marks are in host byte order.
        self.cmp(MetaKey::Mark, CmpOp::Eq, mark.to_ne_bytes().to_vec())
    }

    /// Send the connection from the address of the interface it leaves by
    /// (in a [`source_nat`](crate::BaseChain::source_nat) chain).
    #[must_use]
    pub fn masquerade(self) -> Self {
        self.push(Expr::Masquerade)
    }

    /// Hold the packet until a [`Queue`](crate::Queue) with this number
    /// decides; drop it if there is none.
    #[must_use]
    pub fn queue(self, num: u16) -> Self {
        self.push(Expr::Queue(num))
    }

    #[must_use]
    pub fn verdict(self, v: Verdict) -> Self {
        self.push(Expr::Verdict(v))
    }

    #[must_use]
    pub fn accept(self) -> Self {
        self.verdict(Verdict::Accept)
    }

    #[must_use]
    pub fn drop(self) -> Self {
        self.verdict(Verdict::Drop)
    }
}
