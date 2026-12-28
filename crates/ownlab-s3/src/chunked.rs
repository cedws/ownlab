//! `aws-chunked` request bodies (`x-amz-content-sha256: STREAMING-*`).
//!
//! ```text
//! <hex size>[;chunk-signature=<64 hex>]\r\n<data>\r\n     (repeated)
//! 0[;chunk-signature=<64 hex>]\r\n
//! [<name>:<value>\r\n ... x-amz-trailer-signature:<64 hex>\r\n]   (trailers)
//! \r\n
//! ```
//!
//! The format and signature chain are specified in the AWS S3 API
//! reference: "Signature Calculations for the Authorization Header:
//! Transferring Payload in Multiple Chunks" and "Using trailing headers
//! with chunked uploads"
//! (<https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-streaming.html>,
//! <https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-streaming-trailers.html>).
//!
//! Chunks are streamed to the sink and hashed as they arrive, never held
//! in memory whole: a chunk may declare up to 2^64 bytes, and only the
//! object size limit applies.

use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

use crate::sigv4::ChunkSigner;

/// Longest chunk header (`<size>;chunk-signature=<sig>\r\n` is under 100
/// bytes); stops a client from making the server buffer an endless line.
pub(crate) const MAX_CHUNK_META: u64 = 1024;
/// Most bytes of trailing headers.
const MAX_TRAILERS: u64 = 16 * 1024;
/// Most trailing headers.
const MAX_TRAILER_HEADERS: usize = 100;

/// Where decoded body bytes go.
pub(crate) trait Sink {
    async fn write(&mut self, data: &[u8]) -> std::io::Result<()>;
}

pub(crate) fn bad(msg: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("bad aws-chunked body: {msg}"),
    )
}

fn signature_mismatch(what: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!("{what} signature does not match"),
    )
}

/// A parsed chunk header.
#[derive(Debug, PartialEq, Eq)]
struct ChunkMeta<'a> {
    size: u64,
    signature: Option<&'a str>,
}

/// Parse `<hex size>[;chunk-signature=<64 hex>]\r\n`.
fn parse_chunk_meta(line: &[u8]) -> Option<ChunkMeta<'_>> {
    let line = std::str::from_utf8(line.strip_suffix(b"\r\n")?).ok()?;
    let (size, ext) = match line.split_once(';') {
        Some((size, ext)) => (size, Some(ext)),
        None => (line, None),
    };
    if size.is_empty() || size.len() > 16 {
        return None;
    }
    let size = u64::from_str_radix(size, 16).ok()?;
    let signature = match ext {
        None => None,
        Some(ext) => {
            let sig = ext.strip_prefix("chunk-signature=")?;
            if sig.len() != 64 || !sig.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            Some(sig)
        }
    };
    Some(ChunkMeta { size, signature })
}

/// Decode an `aws-chunked` body from `reader` into `sink`. With a `signer`
/// (the signed `STREAMING-AWS4-HMAC-SHA256-*` modes) every chunk must be
/// signed, and trailing headers, if any, must carry a valid
/// `x-amz-trailer-signature`. The body must end with a zero-size chunk.
pub(crate) async fn decode(
    reader: &mut (impl AsyncBufRead + Unpin),
    mut signer: Option<ChunkSigner>,
    sink: &mut impl Sink,
) -> std::io::Result<()> {
    let mut line = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        line.clear();
        let n = reader
            .take(MAX_CHUNK_META)
            .read_until(b'\n', &mut line)
            .await?;
        if n == 0 {
            return Err(bad("body ends before the final chunk"));
        }
        if line.last() != Some(&b'\n') {
            return Err(if n as u64 == MAX_CHUNK_META {
                bad("chunk header too long")
            } else {
                bad("body ends inside a chunk header")
            });
        }
        let meta = parse_chunk_meta(&line).ok_or_else(|| bad("malformed chunk header"))?;
        if signer.is_some() && meta.signature.is_none() {
            return Err(bad("unsigned chunk in a signed body"));
        }

        let mut hasher = signer.as_ref().map(|_| Sha256::new());
        let mut remaining = meta.size;
        while remaining > 0 {
            let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let n = reader.read(&mut buf[..want]).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            if let Some(h) = &mut hasher {
                h.update(&buf[..n]);
            }
            // Bytes reach the sink before the chunk's signature is checked;
            // a mismatch fails the whole body, which the caller discards.
            sink.write(&buf[..n]).await?;
            remaining -= n as u64;
        }
        if let (Some(signer), Some(hasher), Some(sig)) = (&mut signer, hasher, meta.signature)
            && !signer.verify_chunk(&hasher.finalize(), sig)
        {
            return Err(signature_mismatch("chunk"));
        }
        if meta.size == 0 {
            break;
        }
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(bad("chunk not followed by CRLF"));
        }
    }

    // Trailing headers (checksums), up to the end of the body.
    let mut rest = Vec::new();
    reader.take(MAX_TRAILERS + 1).read_to_end(&mut rest).await?;
    if rest.len() as u64 > MAX_TRAILERS {
        return Err(bad("trailing headers too large"));
    }
    verify_trailers(&rest, signer.as_ref())
}

/// Check the trailing headers of a signed body. They are optional, but
/// present ones must be signed: `x-amz-trailer-signature` covers the other
/// headers as sorted, lower-cased `name:value\n` lines. Unsigned bodies'
/// trailers are only checked for size.
fn verify_trailers(block: &[u8], signer: Option<&ChunkSigner>) -> std::io::Result<()> {
    let text = std::str::from_utf8(block).map_err(|_| bad("trailing headers are not UTF-8"))?;
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() > MAX_TRAILER_HEADERS {
        return Err(bad("too many trailing headers"));
    }
    let Some(signer) = signer else {
        return Ok(());
    };
    if lines.is_empty() {
        return Ok(());
    }

    let mut signature = None;
    let mut canonical_lines = Vec::with_capacity(lines.len());
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad("malformed trailing header"));
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "x-amz-trailer-signature" {
            signature = Some(value);
        } else {
            canonical_lines.push(format!("{name}:{value}\n"));
        }
    }
    let signature = signature.ok_or_else(|| bad("trailing headers are not signed"))?;
    canonical_lines.sort_unstable();
    if signer.verify_trailer(canonical_lines.concat().as_bytes(), signature) {
        Ok(())
    } else {
        Err(signature_mismatch("trailer"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sigv4::{AuthHeader, ChunkSigner};

    #[derive(Default)]
    struct Collect(Vec<u8>);

    impl Sink for Collect {
        fn write(&mut self, data: &[u8]) -> impl Future<Output = std::io::Result<()>> {
            self.0.extend_from_slice(data);
            std::future::ready(Ok(()))
        }
    }

    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    fn signer(seed: &str) -> ChunkSigner {
        let auth = AuthHeader {
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            date: "20130524".into(),
            region: "us-east-1".into(),
            service: "s3".into(),
            signed_headers: Vec::new(),
            signature: seed.into(),
        };
        ChunkSigner::new(&auth, "20130524T000000Z", SECRET)
    }

    /// The 66560-byte body of the AWS example: chunks of 64 KiB and 1 KiB.
    fn example_body(sigs: [&str; 3], trailers: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for (size, sig) in [(0x10000, sigs[0]), (0x400, sigs[1])] {
            body.extend_from_slice(format!("{size:x};chunk-signature={sig}\r\n").as_bytes());
            body.extend(std::iter::repeat_n(b'a', size));
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("0;chunk-signature={}\r\n\r\n", sigs[2]).as_bytes());
        body.extend_from_slice(trailers);
        body
    }

    async fn run(body: &[u8], signer: Option<ChunkSigner>) -> std::io::Result<Vec<u8>> {
        let mut sink = Collect::default();
        let mut reader = tokio::io::BufReader::new(body);
        decode(&mut reader, signer, &mut sink)
            .await
            .map(|()| sink.0)
    }

    // Test vectors from the AWS documentation ("Signature Calculations
    // for the Authorization Header: Transferring Payload in Multiple
    // Chunks").
    const EXAMPLE_SEED: &str = "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9";
    const EXAMPLE_SIGS: [&str; 3] = [
        "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
        "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
        "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
    ];

    #[tokio::test]
    async fn aws_example_signed_chunks() {
        let body = example_body(EXAMPLE_SIGS, b"");
        let data = run(&body, Some(signer(EXAMPLE_SEED))).await.unwrap();
        assert_eq!(data.len(), 66560);
        assert!(data.iter().all(|&b| b == b'a'));
        // Unsigned decoding of the same body ignores the signatures.
        assert_eq!(run(&body, None).await.unwrap().len(), 66560);
    }

    #[tokio::test]
    async fn tampered_or_reordered_chunks_are_rejected() {
        // Altered data.
        let mut body = example_body(EXAMPLE_SIGS, b"");
        let header_len = body.iter().position(|&b| b == b'\n').unwrap() + 1;
        body[header_len] = b'b'; // the first data byte
        let e = run(&body, Some(signer(EXAMPLE_SEED))).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);

        // A different seed (another request's signature).
        let body = example_body(EXAMPLE_SIGS, b"");
        let other_seed = EXAMPLE_SIGS[0];
        assert!(run(&body, Some(signer(other_seed))).await.is_err());

        // The final chunk dropped.
        let mut body = example_body(EXAMPLE_SIGS, b"");
        let end = body.len() - (2 + 2 + 1 + 17 + 64);
        body.truncate(end);
        assert!(run(&body, Some(signer(EXAMPLE_SEED))).await.is_err());

        // An unsigned chunk in a signed body.
        let e = run(b"0\r\n\r\n", Some(signer(EXAMPLE_SEED)))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("unsigned chunk"), "{e}");
    }

    #[tokio::test]
    async fn aws_example_signed_trailers() {
        // From https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-streaming-trailers.html
        let seed = "106e2a8a18243abcf37539882f36619c00e2dfc72633413f02d3b74544bfeb8e";
        let sigs = [
            "b474d8862b1487a5145d686f57f013e54db672cee1c953b3010fb58501ef5aa2",
            "1c1344b170168f8e65b41376b44b20fe354e373826ccbbe2c1d40a8cae51e5c7",
            "2ca2aba2005185cf7159c6277faf83795951dd77a3a99e6e65d5c9f85863f992",
        ];
        let trailers = b"x-amz-checksum-crc32c:sOO8/Q==\r\n\
            x-amz-trailer-signature:d81f82fc3505edab99d459891051a732e8730629a2e4a59689829ca17fe2e435";
        let body = example_body(sigs, trailers);
        assert_eq!(run(&body, Some(signer(seed))).await.unwrap().len(), 66560);

        // An altered checksum, and a missing trailer signature.
        let mut altered_trailers = trailers.to_vec();
        altered_trailers[22] = b'x'; // the `s` of `sOO8/Q==`
        let altered = example_body(sigs, &altered_trailers);
        assert!(run(&altered, Some(signer(seed))).await.is_err());
        let unsigned = example_body(sigs, b"x-amz-checksum-crc32c:sOO8/Q==\r\n");
        assert!(run(&unsigned, Some(signer(seed))).await.is_err());
        // Without a signer (STREAMING-UNSIGNED-PAYLOAD-TRAILER), trailers
        // are accepted as they are.
        assert!(run(&unsigned, None).await.is_ok());
    }

    #[test]
    fn chunk_headers() {
        let sig = "a".repeat(64);
        assert_eq!(
            parse_chunk_meta(b"400\r\n"),
            Some(ChunkMeta {
                size: 1024,
                signature: None
            })
        );
        let with_sig = format!("0;chunk-signature={sig}\r\n");
        assert_eq!(
            parse_chunk_meta(with_sig.as_bytes()),
            Some(ChunkMeta {
                size: 0,
                signature: Some(&sig)
            })
        );
        for bad in [
            &b"400\n"[..],
            b"\r\n",
            b"xyz\r\n",
            b"10000000000000000\r\n",
            b"4;chunk-signature=00\r\n",
            b"4;other=1\r\n",
        ] {
            assert_eq!(
                parse_chunk_meta(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    fn replace(b: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < b.len() {
            if b[at..].starts_with(from) {
                out.extend_from_slice(to);
                at += from.len();
            } else {
                out.push(b[at]);
                at += 1;
            }
        }
        out
    }

    /// The model is `proofs/Ownlab/Chunked.lean`. Its signatures are
    /// stand-ins: `sign` lines say what each is of.
    #[tokio::test]
    async fn bodies_match_the_model() {
        let unhex = |s: &str| match s {
            "-" => Vec::new(),
            s => hex::decode(s).unwrap(),
        };
        let seed = "e".repeat(64);
        let mut signed = false;
        // Stand-ins, and what they stand for.
        let mut signatures: Vec<(Vec<u8>, String)> = Vec::new();
        let mut body = Vec::new();
        for line in include_str!("../testdata/chunked.txt").lines().skip(2) {
            let words: Vec<&str> = line.split(' ').collect();
            match words[0] {
                "case" => {
                    signed = words[2] == "true";
                    signatures = vec![(seed.clone().into_bytes(), seed.clone())];
                }
                "sign" => {
                    let prev = unhex(words[3]);
                    let (_, prev) = signatures.iter().find(|(s, _)| *s == prev).unwrap();
                    let real = signer(&seed).sign_after(prev, words[1], &unhex(words[4]));
                    signatures.push((unhex(words[2]), real));
                }
                "body" => {
                    body = unhex(words[1]);
                    for (stand_in, real) in &signatures {
                        body = replace(&body, stand_in, real.as_bytes());
                    }
                }
                "decoded" => {
                    let got = run(&body, signed.then(|| signer(&seed))).await.ok();
                    let expected = (words[1] != "none").then(|| unhex(words[1]));
                    assert_eq!(got, expected, "{}", String::from_utf8_lossy(&body));
                }
                "line" => {
                    let mut text = unhex(words[1]);
                    text.push(b'\n');
                    let got = parse_chunk_meta(&text).map_or("none".to_owned(), |m| {
                        let sig = m.signature.map_or("-".to_owned(), hex::encode);
                        format!("{} {sig}", m.size)
                    });
                    assert_eq!(got, words[2..].join(" "), "{line}");
                }
                other => panic!("{other}"),
            }
        }
    }
}
