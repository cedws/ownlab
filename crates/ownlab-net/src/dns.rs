//! A small DNS server for instances.
//!
//! Every query is attributed to an instance by its (anti-spoofed) source
//! address, then the [`Backend`] decides:
//!
//! - names under `ownlab.internal` are answered from daemon state;
//! - other names are forwarded upstream only if the instance may use the
//!   internet at all; otherwise the query is refused, so DNS can't be used
//!   as a side channel;
//! - if the name matches one of the instance's hostname egress rules, the A
//!   records in the upstream answer are allowed through the firewall for
//!   their TTL.
//!
//! The codec handles exactly what this needs: one question per query, A/AAAA
//! answers, and name compression when reading upstream responses.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use tokio::net::UdpSocket;

use crate::limit::{Limiter, Limits, Owners};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;
const RCODE_SERVFAIL: u8 = 2;

/// Queries in flight at once. Each forwarded query holds a
/// socket for up to the upstream timeout, so without a cap an instance
/// flooding queries could exhaust the daemon's file descriptors. Less for
/// each project and instance, so that a noisy one can't use up the share of
/// the others.
const IN_FLIGHT: Limits = Limits {
    total: 2048,
    per_project: 256,
    per_client: 32,
};

/// What to do with a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Authoritative answer: the A or AAAA records among these that the
    /// query asked for (possibly none = NODATA).
    Records(Vec<IpAddr>),
    NxDomain,
    /// Forward upstream.
    Forward,
    Refused,
}

type BoxFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;

/// Daemon-side policy for DNS.
pub trait Backend: Send + Sync + 'static {
    /// `name` is lowercase without the trailing dot.
    fn answer(&self, client: Ipv4Addr, name: String, qtype: u16) -> BoxFuture<Answer>;
    /// Called with the A and AAAA records of every upstream answer. The
    /// reply is sent once the returned future completes.
    fn learned(&self, client: Ipv4Addr, name: String, addrs: Vec<(IpAddr, u32)>) -> BoxFuture<()>;
}

/// A parsed query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub flags: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Bytes of the question section (copied into responses).
    question: Vec<u8>,
}

/// Parse a query with exactly one question.
pub fn parse_query(buf: &[u8]) -> Result<Query> {
    if buf.len() < 12 {
        bail!("short packet");
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if flags & 0x8000 != 0 || qdcount != 1 {
        bail!("not a single-question query");
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        let len = *buf
            .get(pos)
            .ok_or_else(|| anyhow::anyhow!("truncated name"))? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            bail!("compressed question name");
        }
        let label = buf
            .get(pos..pos + len)
            .ok_or_else(|| anyhow::anyhow!("truncated label"))?;
        // The name is matched as text, with labels joined by dots; a dot
        // inside a label would make that text a different name from the
        // one on the wire (and so from the one forwarded upstream).
        if label.contains(&b'.') {
            bail!("label contains a dot");
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += len;
    }
    let tail = buf
        .get(pos..pos + 4)
        .ok_or_else(|| anyhow::anyhow!("truncated question"))?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);
    Ok(Query {
        id,
        flags,
        name: labels.join("."),
        qtype,
        qclass,
        question: buf[12..pos + 4].to_vec(),
    })
}

/// Build a response to `q` with `rcode` and the addresses its type asks
/// for: A records for the IPv4 ones, AAAA for the IPv6 ones.
pub fn build_response(
    q: &Query,
    rcode: u8,
    authoritative: bool,
    addrs: &[IpAddr],
    ttl: u32,
) -> Vec<u8> {
    let answers: Vec<IpAddr> = addrs
        .iter()
        .filter(|a| {
            q.qclass == CLASS_IN
                && match a {
                    IpAddr::V4(_) => q.qtype == TYPE_A,
                    IpAddr::V6(_) => q.qtype == TYPE_AAAA,
                }
        })
        .copied()
        .collect();
    let mut out = Vec::with_capacity(12 + q.question.len() + answers.len() * 16);
    out.extend_from_slice(&q.id.to_be_bytes());
    // QR=1, opcode copied, AA, RD copied, RA=1, rcode.
    let mut flags: u16 =
        0x8000 | (q.flags & 0x7800) | (q.flags & 0x0100) | 0x0080 | u16::from(rcode & 0x0F);
    if authoritative {
        flags |= 0x0400;
    }
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&u16::try_from(answers.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&q.question);
    for ip in answers {
        out.extend_from_slice(&[0xC0, 0x0C]); // pointer to the question name
        let (rtype, data) = match ip {
            IpAddr::V4(a) => (TYPE_A, a.octets().to_vec()),
            IpAddr::V6(a) => (TYPE_AAAA, a.octets().to_vec()),
        };
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&u16::try_from(data.len()).expect("4 or 16").to_be_bytes());
        out.extend_from_slice(&data);
    }
    out
}

/// Skip a (possibly compressed) name, returning the position after it.
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)?;
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        pos += 1 + len as usize;
        if len == 0 {
            return Some(pos);
        }
    }
}

/// Extract A and AAAA records (address, TTL) from a response.
pub fn answer_addresses(buf: &[u8]) -> Vec<(IpAddr, u32)> {
    let mut out = Vec::new();
    if buf.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]);
    let an = u16::from_be_bytes([buf[6], buf[7]]);
    let mut pos = 12;
    for _ in 0..qd {
        let Some(p) = skip_name(buf, pos) else {
            return out;
        };
        pos = p + 4;
    }
    for _ in 0..an {
        let Some(p) = skip_name(buf, pos) else {
            return out;
        };
        let Some(rr) = buf.get(p..p + 10) else {
            return out;
        };
        let rtype = u16::from_be_bytes([rr[0], rr[1]]);
        let ttl = u32::from_be_bytes([rr[4], rr[5], rr[6], rr[7]]);
        let rdlen = u16::from_be_bytes([rr[8], rr[9]]) as usize;
        let data = p + 10;
        if rtype == TYPE_A
            && rdlen == 4
            && let Some(d) = buf.get(data..data + 4)
        {
            out.push((IpAddr::V4(Ipv4Addr::new(d[0], d[1], d[2], d[3])), ttl));
        } else if rtype == TYPE_AAAA
            && rdlen == 16
            && let Some(d) = buf.get(data..data + 16)
            && let Ok(octets) = <[u8; 16]>::try_from(d)
        {
            out.push((IpAddr::V6(std::net::Ipv6Addr::from(octets)), ttl));
        }
        pos = data + rdlen;
    }
    out
}

/// Serve DNS on `socket` until the task is dropped.
pub async fn serve(
    socket: UdpSocket,
    backend: Arc<dyn Backend>,
    upstream: SocketAddr,
    owners: &Owners,
) -> Result<()> {
    let socket = Arc::new(socket);
    let in_flight = Limiter::new(owners, IN_FLIGHT);
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = match socket.recv_from(&mut buf).await {
            Ok(received) => received,
            Err(e) => {
                // Of one packet (or out of memory): not the end of DNS.
                tracing::warn!("DNS: receive: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let SocketAddr::V4(peer4) = peer else {
            continue;
        };
        let Ok(query) = parse_query(&buf[..n]) else {
            continue;
        };
        // Over the limit: drop the query; resolvers retry.
        let Some(slot) = in_flight.acquire(peer.ip()) else {
            continue;
        };
        let packet = buf[..n].to_vec();
        let socket = Arc::clone(&socket);
        let backend = Arc::clone(&backend);
        tokio::spawn(async move {
            let _slot = slot;
            let client = *peer4.ip();
            let answer = backend.answer(client, query.name.clone(), query.qtype);
            let reply = match answer.await {
                Answer::Records(addrs) => build_response(&query, 0, true, &addrs, 5),
                Answer::NxDomain => build_response(&query, RCODE_NXDOMAIN, true, &[], 5),
                Answer::Refused => build_response(&query, RCODE_REFUSED, false, &[], 0),
                Answer::Forward => match forward(&query, &packet, upstream).await {
                    Ok(resp) => {
                        // Every answer, matched by a rule or not: the client
                        // caches it, and a rule added later must cover it.
                        let addrs = answer_addresses(&resp);
                        if !addrs.is_empty() {
                            // Install before replying, so the client's
                            // first connection is already allowed.
                            backend.learned(client, query.name.clone(), addrs).await;
                        }
                        resp
                    }
                    Err(e) => {
                        tracing::debug!(name = %query.name, error = %e, "upstream DNS failed");
                        build_response(&query, RCODE_SERVFAIL, false, &[], 0)
                    }
                },
            };
            let _ = socket.send_to(&reply, peer).await;
        });
    }
}

/// Forward `packet` upstream and return the matching response.
///
/// The A records of a forwarded answer open firewall holes for egress
/// rules, so only a genuine reply may be accepted: the socket is connected
/// (the kernel drops datagrams from other sources), and the reply must
/// carry the query's ID and question.
async fn forward(query: &Query, packet: &[u8], upstream: SocketAddr) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(upstream).await?;
    sock.send(packet).await?;
    let mut buf = vec![0u8; 4096];
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let n = sock.recv(&mut buf).await?;
            if is_response_to(query, &buf[..n]) {
                return Ok(buf[..n].to_vec());
            }
        }
    })
    .await?
}

/// Is `resp` a response to `query` (same ID, QR set, same question)?
fn is_response_to(query: &Query, resp: &[u8]) -> bool {
    let question_end = 12 + query.question.len();
    resp.len() >= question_end
        && resp[0..2] == query.id.to_be_bytes()
        && resp[2] & 0x80 != 0
        && resp[4..6] == 1u16.to_be_bytes()
        && resp[12..question_end].eq_ignore_ascii_case(&query.question)
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`): for
/// every message of up to the given length.
#[cfg(kani)]
mod verified {
    use super::*;

    fn message<const N: usize>(buf: &[u8; N]) -> &[u8] {
        let len: usize = kani::any();
        kani::assume(len <= N);
        &buf[..len]
    }

    /// Whether `end` may be where a name that starts at `pos` ends.
    fn may_end(buf: &[u8], pos: usize, end: usize) -> bool {
        pos < buf.len() && pos < end && end <= buf.len() + 64
    }

    /// Skipping a name never panics, and always gets further.
    #[kani::proof]
    #[kani::unwind(44)]
    fn names_are_skipped() {
        let buf: [u8; 42] = kani::any();
        let buf = message(&buf);
        let pos: usize = kani::any();
        kani::assume(pos <= 1 << 20);
        if let Some(end) = skip_name(buf, pos) {
            assert!(may_end(buf, pos, end));
        }
    }

    /// What `names_are_skipped` says of [`skip_name`], and no more.
    fn some_name(buf: &[u8], pos: usize) -> Option<usize> {
        let end: Option<usize> = kani::any();
        kani::assume(end.is_none_or(|end| may_end(buf, pos, end)));
        end
    }

    /// No response makes reading it panic.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(skip_name, some_name)]
    fn responses_are_read() {
        let mut buf: [u8; 42] = kani::any();
        // At most two questions and two answers.
        buf[4] = 0;
        buf[6] = 0;
        kani::assume(buf[5] <= 2 && buf[7] <= 2);
        let found = answer_addresses(message(&buf));
        assert!(found.len() <= usize::from(buf[7]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut b = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            b.push(u8::try_from(label.len()).unwrap());
            b.extend_from_slice(label.as_bytes());
        }
        b.push(0);
        b.extend_from_slice(&qtype.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        b
    }

    #[test]
    fn parses_and_answers() {
        let q = parse_query(&query("DB.Backend.ownlab.internal", TYPE_A)).unwrap();
        assert_eq!(q.name, "db.backend.ownlab.internal");
        assert_eq!(q.id, 0x1234);
        let ip = Ipv4Addr::new(10, 80, 0, 3);
        let resp = build_response(&q, 0, true, &[ip.into()], 5);
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[3] & 0x0F, 0);
        assert_eq!(answer_addresses(&resp), vec![(ip.into(), 5)]);
    }

    #[test]
    fn aaaa_gets_no_a_records() {
        let q = parse_query(&query("db.backend.ownlab.internal", TYPE_AAAA)).unwrap();
        let resp = build_response(&q, 0, true, &[Ipv4Addr::LOCALHOST.into()], 5);
        assert_eq!(answer_addresses(&resp), [] as [(IpAddr, u32); 0]);
        // An AAAA record: 16 bytes of address after the 12-byte header,
        // the question, and the record's 12 bytes of name, type, class,
        // TTL, and length.
        let ip6: std::net::Ipv6Addr = "fd12:3456:789a:1::2".parse().unwrap();
        let resp = build_response(&q, 0, true, &[Ipv4Addr::LOCALHOST.into(), ip6.into()], 5);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        assert_eq!(resp[resp.len() - 16..], ip6.octets());
        assert_eq!(answer_addresses(&resp), vec![(ip6.into(), 5)]);
        let a = parse_query(&query("db.backend.ownlab.internal", TYPE_A)).unwrap();
        let resp = build_response(&a, 0, true, &[ip6.into()], 5);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
    }

    #[test]
    fn matches_responses_to_their_query() {
        let q = parse_query(&query("api.example.com", TYPE_A)).unwrap();
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        let resp = build_response(&q, 0, false, &[ip.into()], 60);
        assert!(is_response_to(&q, &resp));

        // Resolvers may randomize the case of the name (0x20 encoding).
        let mut mixed = resp.clone();
        mixed[13] = b'A';
        assert!(is_response_to(&q, &mixed));

        let mut wrong_id = resp.clone();
        wrong_id[1] ^= 1;
        assert!(!is_response_to(&q, &wrong_id));

        let other = parse_query(&query("evil.example.com", TYPE_A)).unwrap();
        let other = build_response(&Query { id: q.id, ..other }, 0, false, &[ip.into()], 60);
        assert!(!is_response_to(&q, &other));

        assert!(!is_response_to(&q, &query("api.example.com", TYPE_A)));
        assert!(!is_response_to(&q, &resp[..10]));
    }

    #[test]
    fn labels_with_dots_are_rejected() {
        // `a.b` as one label would read as the two-label name `a.b`.
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&[3, b'a', b'.', b'b', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        assert!(parse_query(&q).is_err());
    }

    #[test]
    fn rejects_responses_and_garbage() {
        let mut r = query("x.y", TYPE_A);
        r[2] |= 0x80;
        assert!(parse_query(&r).is_err());
        assert!(parse_query(&[1, 2, 3]).is_err());
    }

    fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        if b.is_empty() {
            return "-".into();
        }
        b.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    fn unhex(s: &str) -> Vec<u8> {
        if s == "-" {
            return Vec::new();
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The model is `proofs/Ownlab/Dns.lean`.
    #[test]
    fn messages_match_the_model() {
        for line in include_str!("../testdata/dns.txt").lines().skip(2) {
            let (input, expected) = line.split_once(" = ").unwrap();
            let words: Vec<&str> = input.split(' ').collect();
            let b = unhex(words[1]);
            let got = match words[0] {
                "query" => match parse_query(&b) {
                    Err(_) => "none".to_owned(),
                    Ok(q) => {
                        // The model's name is bytes; the text has U+FFFD
                        // for those that aren't UTF-8.
                        let name = expected.split(' ').nth(4).expect("a query");
                        assert_eq!(q.name, String::from_utf8_lossy(&unhex(name)), "{line}");
                        let question = hex(&q.question);
                        format!(
                            "{} {} {} {} {name} {question}",
                            q.id, q.flags, q.qtype, q.qclass
                        )
                    }
                },
                "response" => {
                    let (rcode, ttl) = (words[2].parse().unwrap(), words[4].parse().unwrap());
                    let addrs = words[5..].iter().filter(|a| !a.is_empty());
                    let addrs: Vec<IpAddr> = addrs.map(|a| a.parse().unwrap()).collect();
                    let q = parse_query(&b).unwrap();
                    hex(&build_response(&q, rcode, words[3] == "true", &addrs, ttl))
                }
                "matches" => {
                    is_response_to(&parse_query(&b).unwrap(), &unhex(words[2])).to_string()
                }
                "answers" => {
                    let expected: Vec<(IpAddr, u32)> = expected
                        .split_whitespace()
                        .map(|a| a.split_once(',').unwrap())
                        .map(|(a, ttl)| (a.parse().unwrap(), ttl.parse().unwrap()))
                        .collect();
                    assert_eq!(answer_addresses(&b), expected, "{line}");
                    continue;
                }
                other => panic!("{other}"),
            };
            assert_eq!(got, expected, "{line}");
        }
    }
}
