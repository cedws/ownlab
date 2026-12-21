//! Sets: their key types and elements.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use ipnet::{Ipv4Net, Ipv6Net};

use crate::Family;
use crate::wire::{Attrs, Batch, MsgType, NLM_F_CREATE};

/// What a set's key (or one field of a concatenated key) holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// An interface name (`ifname`), 16 bytes.
    Ifname,
    Ipv4Addr,
    Ipv6Addr,
    /// A layer 4 protocol number (`inet_proto`).
    InetProto,
    /// A port (`inet_service`).
    InetService,
    /// An ICMP or `ICMPv6` type (one byte).
    IcmpType,
}

impl KeyType {
    /// `nf_tables`' number for the type. Only `nft` reads it, to print the
    /// set; the kernel goes by the key's length.
    fn id(self) -> u32 {
        match self {
            Self::Ifname => 41,
            Self::Ipv4Addr => 7,
            Self::Ipv6Addr => 8,
            Self::InetProto => 12,
            Self::InetService => 13,
            Self::IcmpType => 29,
        }
    }

    /// Bytes of a value.
    fn len(self) -> usize {
        match self {
            Self::Ifname | Self::Ipv6Addr => 16,
            Self::Ipv4Addr => 4,
            Self::InetProto | Self::IcmpType => 1,
            Self::InetService => 2,
        }
    }

    /// Bytes a value takes as one field of a concatenated key: padded to 32
    /// bits.
    fn padded_len(self) -> usize {
        self.len().next_multiple_of(4)
    }
}

/// One field of an element's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Ifname(String),
    Ip(Ipv4Addr),
    Ip6(Ipv6Addr),
    Proto(u8),
    Port(u16),
    IcmpType(u8),
}

impl Value {
    fn key_type(&self) -> KeyType {
        match self {
            Self::Ifname(_) => KeyType::Ifname,
            Self::Ip(_) => KeyType::Ipv4Addr,
            Self::Ip6(_) => KeyType::Ipv6Addr,
            Self::Proto(_) => KeyType::InetProto,
            Self::Port(_) => KeyType::InetService,
            Self::IcmpType(_) => KeyType::IcmpType,
        }
    }

    /// Append the value in network byte order, padded to a whole word if it
    /// is one field of several.
    fn encode(&self, out: &mut Vec<u8>, padded: bool) {
        let start = out.len();
        match self {
            Self::Ifname(name) => out.extend_from_slice(name.as_bytes()),
            Self::Ip(ip) => out.extend_from_slice(&ip.octets()),
            Self::Ip6(ip) => out.extend_from_slice(&ip.octets()),
            Self::Proto(p) | Self::IcmpType(p) => out.push(*p),
            Self::Port(p) => out.extend_from_slice(&p.to_be_bytes()),
        }
        if padded {
            out.resize(start + self.key_type().padded_len(), 0);
        }
    }
}

fn encode_key(key: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in key {
        v.encode(&mut out, key.len() > 1);
    }
    out
}

/// An element of a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    key: Vec<Value>,
    /// The last key of a range, in a set of ranges with concatenated keys.
    range_end: Option<Vec<Value>>,
    /// Marks the end of an interval in a set of plain ranges.
    interval_end: bool,
    timeout: Option<Duration>,
}

impl Element {
    pub fn new(key: Vec<Value>) -> Self {
        Self {
            key,
            range_end: None,
            interval_end: false,
            timeout: None,
        }
    }

    /// An element covering the keys from `self` to `end` (inclusive), in a
    /// set with `interval` and a concatenated key.
    #[must_use]
    pub fn to(mut self, end: Vec<Value>) -> Self {
        self.range_end = Some(end);
        self
    }

    /// The element leaves the set after `timeout` (the set needs
    /// [`SetSpec::timeout`]).
    #[must_use]
    pub fn expires_in(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    fn encode(&self, a: &mut Attrs) {
        a.nest(1, |e| {
            e.nest(1, |k| {
                k.bytes(1, &encode_key(&self.key));
            });
            if self.interval_end {
                e.be32(3, 1);
            }
            if let Some(timeout) = self.timeout {
                let ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
                e.be64(4, ms);
            }
            if let Some(end) = &self.range_end {
                e.nest(10, |k| {
                    k.bytes(1, &encode_key(end));
                });
            }
        });
    }
}

/// The elements of a set of address ranges: sorted, with overlapping and
/// adjacent ranges merged, each as a start element and an end marker one
/// past its last address. (A range reaching the end of the address space
/// has no marker.)
pub fn ranges(nets: &[Ipv4Net]) -> Vec<Element> {
    let mut spans: Vec<(u64, u64)> = nets
        .iter()
        .map(|n| {
            (
                u64::from(u32::from(n.network())),
                u64::from(u32::from(n.broadcast())),
            )
        })
        .collect();
    spans.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in spans {
        match merged.last_mut() {
            Some(last) if start <= last.1 + 1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let ip = |v: u64| Value::Ip(Ipv4Addr::from(u32::try_from(v).expect("in range")));
    let mut out = Vec::new();
    for (start, end) in merged {
        out.push(Element::new(vec![ip(start)]));
        if end < u64::from(u32::MAX) {
            let mut marker = Element::new(vec![ip(end + 1)]);
            marker.interval_end = true;
            out.push(marker);
        }
    }
    out
}

/// [`ranges`] for IPv6.
pub fn ranges6(nets: &[Ipv6Net]) -> Vec<Element> {
    let mut spans: Vec<(u128, u128)> = nets
        .iter()
        .map(|n| (u128::from(n.network()), u128::from(n.broadcast())))
        .collect();
    spans.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (start, end) in spans {
        match merged.last_mut() {
            Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let ip = |v: u128| Value::Ip6(std::net::Ipv6Addr::from(v));
    let mut out = Vec::new();
    for (start, end) in merged {
        out.push(Element::new(vec![ip(start)]));
        if end < u128::MAX {
            let mut marker = Element::new(vec![ip(end + 1)]);
            marker.interval_end = true;
            out.push(marker);
        }
    }
    out
}

/// A set's definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetSpec {
    pub(crate) name: String,
    pub(crate) keys: Vec<KeyType>,
    pub(crate) interval: bool,
    pub(crate) timeout: bool,
    pub(crate) anonymous: bool,
}

impl SetSpec {
    /// A named set whose elements are keys of the given fields.
    pub fn new(name: impl Into<String>, keys: &[KeyType]) -> Self {
        Self {
            name: name.into(),
            keys: keys.to_vec(),
            interval: false,
            timeout: false,
            anonymous: false,
        }
    }

    /// A set only a rule can use, which goes away with it.
    pub fn anonymous(keys: &[KeyType]) -> Self {
        Self {
            anonymous: true,
            ..Self::new("__set%d", keys)
        }
    }

    /// Elements may be ranges.
    #[must_use]
    pub fn interval(mut self) -> Self {
        self.interval = true;
        self
    }

    /// Elements may expire.
    #[must_use]
    pub fn timeout(mut self) -> Self {
        self.timeout = true;
        self
    }

    fn concatenated(&self) -> bool {
        self.keys.len() > 1
    }

    pub(crate) fn encode(&self, a: &mut Attrs, table: &str, id: u32) {
        // `NFT_SET_*`: anonymous 1, constant 2, interval 4, timeout 0x10,
        // concatenated ranges 0x80.
        let mut flags = 0u32;
        if self.anonymous {
            flags |= 1 | 2;
        }
        if self.interval {
            flags |= 4;
            if self.concatenated() {
                flags |= 0x80;
            }
        }
        if self.timeout {
            flags |= 0x10;
        }
        let key_type = self.keys.iter().fold(0, |t, k| (t << 6) | k.id());
        let key_len: usize = if self.concatenated() {
            self.keys.iter().map(|k| k.padded_len()).sum()
        } else {
            self.keys[0].len()
        };
        a.string(1, table)
            .string(2, &self.name)
            .be32(3, flags)
            .be32(4, key_type)
            .be32(5, u32::try_from(key_len).expect("small"))
            .be32(10, id);
        if self.interval && self.concatenated() {
            // The length of each field, so the kernel can match ranges
            // field by field.
            a.nest(9, |d| {
                d.nest(2, |fields| {
                    for k in &self.keys {
                        fields.nest(1, |f| {
                            f.be32(1, u32::try_from(k.len()).expect("small"));
                        });
                    }
                });
            });
        }
    }
}

/// Add `elements` to the set (named `set`, or by `id` in the same batch).
pub(crate) fn add_elements(
    batch: &mut Batch,
    family: Family,
    table: &str,
    set: &str,
    id: Option<u32>,
    elements: &[Element],
) {
    if elements.is_empty() {
        return;
    }
    batch.message(MsgType::NewSetElem, family.nfproto(), NLM_F_CREATE, |a| {
        a.string(1, table).string(2, set);
        if let Some(id) = id {
            a.be32(4, id);
        }
        a.nest(3, |list| {
            for e in elements {
                e.encode(list);
            }
        });
    });
}

/// Elements for `set` to add to a table that is already loaded.
pub fn elements_batch(family: Family, table: &str, set: &str, elements: &[Element]) -> Batch {
    let mut batch = Batch::new();
    add_elements(&mut batch, family, table, set, None, elements);
    batch
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    fn markers(elements: &[Element]) -> Vec<(String, bool)> {
        elements
            .iter()
            .map(|e| match &e.key[0] {
                Value::Ip(ip) => (ip.to_string(), e.interval_end),
                _ => unreachable!(),
            })
            .collect()
    }

    #[test]
    fn ranges_merge_and_mark_ends() {
        let got = ranges(&[
            net("10.0.0.0/8"),
            net("0.0.0.0/8"),
            net("224.0.0.0/4"),
            net("240.0.0.0/4"),
            net("10.1.0.0/16"),
        ]);
        assert_eq!(
            markers(&got),
            [
                ("0.0.0.0".into(), false),
                ("1.0.0.0".into(), true),
                ("10.0.0.0".into(), false),
                ("11.0.0.0".into(), true),
                // 224/4 and 240/4 are adjacent: one range to the end.
                ("224.0.0.0".into(), false),
            ]
        );
    }

    #[test]
    fn concatenated_keys_are_padded_to_words() {
        let key = encode_key(&[
            Value::Ip("10.80.0.2".parse().unwrap()),
            Value::Proto(6),
            Value::Port(5432),
        ]);
        assert_eq!(key, [10, 80, 0, 2, 6, 0, 0, 0, 0x15, 0x38, 0, 0]);
        let key = encode_key(&[
            Value::Ifname("tiabc".into()),
            Value::Ip("10.80.0.2".parse().unwrap()),
        ]);
        assert_eq!(key.len(), 20);
        assert_eq!(&key[..6], b"tiabc\0");
    }
}
