//! Netlink wire format: messages and attributes.
//!
//! Everything `nf_tables` takes is a netlink message (a header and a general
//! header, then attributes); attributes are `(length, type, value)`
//! triples padded to four bytes, and may nest.

/// `NFNL_SUBSYS_NFTABLES`.
const SUBSYS_NFTABLES: u16 = 10;
/// Marks an attribute whose value is a list of attributes.
const NLA_F_NESTED: u16 = 0x8000;

pub(crate) const NLM_F_REQUEST: u16 = 0x1;
pub(crate) const NLM_F_ACK: u16 = 0x4;
pub(crate) const NLM_F_CREATE: u16 = 0x400;
pub(crate) const NLM_F_APPEND: u16 = 0x800;

/// `NFNL_MSG_BATCH_BEGIN` and `_END`.
const BATCH_BEGIN: u16 = 0x10;
const BATCH_END: u16 = 0x11;

/// `nf_tables` message types (`enum nf_tables_msg_types`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MsgType {
    NewTable = 0,
    DelTable = 2,
    NewChain = 3,
    NewRule = 6,
    NewSet = 9,
    NewSetElem = 12,
    DelSetElem = 14,
}

/// Writes attributes into a buffer.
#[derive(Debug, Default)]
pub(crate) struct Attrs(Vec<u8>);

fn pad(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

impl Attrs {
    pub(crate) fn bytes(&mut self, ty: u16, value: &[u8]) -> &mut Self {
        let len = u16::try_from(4 + value.len()).expect("attribute fits in 64 KiB");
        self.0.extend_from_slice(&len.to_ne_bytes());
        self.0.extend_from_slice(&ty.to_ne_bytes());
        self.0.extend_from_slice(value);
        pad(&mut self.0);
        self
    }

    /// A NUL-terminated string.
    pub(crate) fn string(&mut self, ty: u16, value: &str) -> &mut Self {
        let mut v = value.as_bytes().to_vec();
        v.push(0);
        self.bytes(ty, &v)
    }

    /// A big-endian (network order) `u32`, as `nf_tables` wants most numbers.
    pub(crate) fn be32(&mut self, ty: u16, value: u32) -> &mut Self {
        self.bytes(ty, &value.to_be_bytes())
    }

    pub(crate) fn be64(&mut self, ty: u16, value: u64) -> &mut Self {
        self.bytes(ty, &value.to_be_bytes())
    }

    /// A nested list of attributes.
    pub(crate) fn nest(&mut self, ty: u16, f: impl FnOnce(&mut Attrs)) -> &mut Self {
        let mut inner = Attrs::default();
        f(&mut inner);
        self.bytes(ty | NLA_F_NESTED, &inner.0)
    }
}

/// One message outside a batch: its header, the general netfilter header with
/// `res_id`, and `attrs`.
pub(crate) fn message(ty: u16, flags: u16, res_id: u16, attrs: &Attrs) -> Vec<u8> {
    let mut b = Batch::default();
    b.header(ty, flags, 0, res_id, &attrs.0);
    b.buf
}

/// The attributes in `data`: (type, value).
pub(crate) fn attributes(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(u16::from_ne_bytes([*data.first()?, *data.get(1)?]));
        let ty = u16::from_ne_bytes([*data.get(2)?, *data.get(3)?]) & 0x3fff;
        let value = data.get(4..len)?;
        data = data.get(len.next_multiple_of(4)..).unwrap_or(&[]);
        Some((ty, value))
    })
}

/// A batch of `nf_tables` messages, applied by the kernel as one transaction.
#[derive(Debug, Default)]
pub struct Batch {
    buf: Vec<u8>,
    seq: u32,
    /// Messages that will be acknowledged.
    pub(crate) acks: usize,
}

impl Batch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.acks == 0
    }

    /// Messages in the batch.
    pub fn len(&self) -> usize {
        self.acks
    }

    fn header(&mut self, ty: u16, flags: u16, family: u8, res_id: u16, attrs: &[u8]) {
        let len = u32::try_from(16 + 4 + attrs.len()).expect("message fits");
        self.seq += 1;
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&self.seq.to_ne_bytes());
        self.buf.extend_from_slice(&0u32.to_ne_bytes()); // port id
        // The general netfilter header: family, version, resource id.
        self.buf.push(family);
        self.buf.push(0);
        self.buf.extend_from_slice(&res_id.to_be_bytes());
        self.buf.extend_from_slice(attrs);
        pad(&mut self.buf);
    }

    /// Add a message of `ty` for `family` with `flags` and the attributes
    /// `f` writes. Every message is acknowledged, so errors are reported
    /// against the message that caused them.
    pub(crate) fn message(
        &mut self,
        ty: MsgType,
        family: u8,
        flags: u16,
        f: impl FnOnce(&mut Attrs),
    ) {
        let mut attrs = Attrs::default();
        f(&mut attrs);
        let flags = NLM_F_REQUEST | NLM_F_ACK | flags;
        self.header(
            (SUBSYS_NFTABLES << 8) | ty as u16,
            flags,
            family,
            0,
            &attrs.0,
        );
        self.acks += 1;
    }

    /// The bytes to send: the messages between batch begin and end markers.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut framed = Batch {
            seq: self.seq,
            ..Batch::default()
        };
        framed.header(BATCH_BEGIN, NLM_F_REQUEST, 0, SUBSYS_NFTABLES, &[]);
        framed.buf.extend_from_slice(&self.buf);
        framed.header(BATCH_END, NLM_F_REQUEST, 0, SUBSYS_NFTABLES, &[]);
        framed.buf
    }

    /// Append the messages of `other`.
    pub fn extend(&mut self, other: &Batch) {
        // Sequence numbers only need to be distinct for matching errors.
        self.buf.extend_from_slice(&other.buf);
        self.seq += other.seq;
        self.acks += other.acks;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_are_padded_and_nested() {
        let mut a = Attrs::default();
        a.string(1, "ab").nest(2, |n| {
            n.be32(1, 7);
        });
        // "ab\0" is 3 bytes: header 4 + 3, padded to 8.
        assert_eq!(&a.0[..8], &[7, 0, 1, 0, b'a', b'b', 0, 0]);
        // The nested attribute follows, flagged as nested, holding one
        // 8-byte attribute: 4 + 8 = 12 bytes.
        assert_eq!(&a.0[8..12], &[12, 0, 2, 0x80]);
        assert_eq!(&a.0[12..], &[8, 0, 1, 0, 0, 0, 0, 7]);
    }

    #[test]
    fn batches_are_framed() {
        let mut b = Batch::new();
        b.message(MsgType::NewTable, 1, 0, |a| {
            a.string(1, "t");
        });
        let wire = b.encode();
        // begin (20 bytes) + message (16 + 4 + 8) + end (20).
        assert_eq!(wire.len(), 20 + 28 + 20);
        assert_eq!(u16::from_ne_bytes([wire[4], wire[5]]), 0x10);
        assert_eq!(
            u16::from_ne_bytes([wire[wire.len() - 16], wire[wire.len() - 15]]),
            0x11
        );
        assert_eq!(b.acks, 1);
    }
}
