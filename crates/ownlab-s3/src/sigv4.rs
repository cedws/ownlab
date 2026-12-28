//! AWS Signature Version 4 verification (header-based).

use axum::http::{HeaderMap, Method};
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Characters AWS leaves unencoded: `A-Z a-z 0-9 - _ . ~`.
const AWS_UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// The parsed `Authorization` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthHeader {
    pub access_key: String,
    pub date: String,
    pub region: String,
    pub service: String,
    pub signed_headers: Vec<String>,
    pub signature: String,
}

pub fn parse_authorization(value: &str) -> Option<AuthHeader> {
    let rest = value.strip_prefix("AWS4-HMAC-SHA256")?.trim();
    let mut credential = None;
    let mut signed = None;
    let mut signature = None;
    for part in rest.split(',') {
        let (k, v) = part.trim().split_once('=')?;
        match k {
            "Credential" => credential = Some(v),
            "SignedHeaders" => signed = Some(v),
            "Signature" => signature = Some(v),
            _ => {}
        }
    }
    let mut scope = credential?.split('/');
    let access_key = scope.next()?.to_owned();
    let date = scope.next()?.to_owned();
    let region = scope.next()?.to_owned();
    let service = scope.next()?.to_owned();
    if scope.next()? != "aws4_request" {
        return None;
    }
    Some(AuthHeader {
        access_key,
        date,
        region,
        service,
        signed_headers: signed?.split(';').map(str::to_owned).collect(),
        signature: signature?.to_owned(),
    })
}

fn aws_encode(s: &str) -> String {
    utf8_percent_encode(s, AWS_UNRESERVED).to_string()
}

/// Canonical query string: decoded, re-encoded the AWS way, sorted.
pub fn canonical_query(raw: &str) -> String {
    let mut pairs: Vec<(String, String)> = raw
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            let dec = |s: &str| percent_decode_str(s).decode_utf8_lossy().into_owned();
            (aws_encode(&dec(k)), aws_encode(&dec(v)))
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn canonical_header_value(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

pub fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, service.as_bytes());
    hmac(&k, b"aws4_request")
}

/// Everything needed to verify a request's signature.
#[derive(Debug)]
pub struct RequestParts<'a> {
    pub method: &'a Method,
    /// Raw (still percent-encoded) path.
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
}

/// The text of a request that is signed. `None` if it couldn't cover a
/// signed header: if a value isn't text, or one of the headers that say what
/// a request does is there twice, which is signed like one value with a comma.
fn canonical_request(signed_headers: &[String], req: &RequestParts<'_>) -> Option<String> {
    let payload_hash = match req.headers.get("x-amz-content-sha256") {
        Some(v) => v.to_str().ok()?,
        None => UNSIGNED_PAYLOAD,
    };
    let mut canonical_headers = String::new();
    for name in signed_headers {
        let values: Vec<String> = req
            .headers
            .get_all(name.as_str())
            .iter()
            .map(|v| v.to_str().ok().map(canonical_header_value))
            .collect::<Option<_>>()?;
        if values.len() > 1 && (name == "host" || name.starts_with("x-amz-")) {
            return None;
        }
        canonical_headers.push_str(&format!("{name}:{}\n", values.join(",")));
    }
    let path = if req.path.is_empty() { "/" } else { req.path };
    Some(format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method.as_str(),
        path,
        canonical_query(req.query),
        canonical_headers,
        signed_headers.join(";"),
        payload_hash
    ))
}

/// Compute the expected signature for `req` signed with `secret`. `None`
/// without a date, or if a signed header can't be covered.
pub fn expected_signature(
    auth: &AuthHeader,
    req: &RequestParts<'_>,
    secret: &str,
) -> Option<String> {
    let amz_date = req.headers.get("x-amz-date")?.to_str().ok()?;
    let canonical_request = canonical_request(&auth.signed_headers, req)?;
    let scope = format!(
        "{}/{}/{}/aws4_request",
        auth.date, auth.region, auth.service
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let key = signing_key(secret, &auth.date, &auth.region, &auth.service);
    Some(hex::encode(hmac(&key, string_to_sign.as_bytes())))
}

/// Constant-time comparison of hex signatures.
pub fn signatures_match(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// How the body is covered by the signature (`x-amz-content-sha256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload<'a> {
    /// `UNSIGNED-PAYLOAD`: the body is not covered.
    Unsigned,
    /// The hex SHA-256 of the whole body.
    Sha256(&'a str),
    /// `aws-chunked` body. `signed`: each chunk carries a signature chained
    /// from the request's. `trailer`: trailing headers (checksums) follow
    /// the last chunk, signed if the chunks are.
    Streaming { signed: bool, trailer: bool },
}

impl<'a> Payload<'a> {
    /// `None` for values this server doesn't support, including the `SigV4a`
    /// (`STREAMING-AWS4-ECDSA-P256-SHA256-*`) modes.
    pub fn parse(value: &'a str) -> Option<Self> {
        Some(match value {
            UNSIGNED_PAYLOAD => Self::Unsigned,
            "STREAMING-UNSIGNED-PAYLOAD-TRAILER" => Self::Streaming {
                signed: false,
                trailer: true,
            },
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" => Self::Streaming {
                signed: true,
                trailer: false,
            },
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" => Self::Streaming {
                signed: true,
                trailer: true,
            },
            v if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) => Self::Sha256(v),
            _ => return None,
        })
    }
}

/// SHA-256 of the empty string, part of every chunk's string to sign.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Verifies the signatures of a `STREAMING-AWS4-HMAC-SHA256-*` body. Each
/// chunk's signature covers the chunk and the previous signature, starting
/// from the request's (the seed), so chunks can't be altered, dropped, or
/// reordered.
#[derive(Clone)]
pub struct ChunkSigner {
    key: Vec<u8>,
    amz_date: String,
    scope: String,
    prev: String,
}

impl std::fmt::Debug for ChunkSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkSigner").finish_non_exhaustive()
    }
}

impl ChunkSigner {
    /// For a request whose signature `seed` has been verified.
    pub fn new(auth: &AuthHeader, amz_date: &str, secret: &str) -> Self {
        Self {
            key: signing_key(secret, &auth.date, &auth.region, &auth.service),
            amz_date: amz_date.to_owned(),
            scope: format!(
                "{}/{}/{}/aws4_request",
                auth.date, auth.region, auth.service
            ),
            prev: auth.signature.clone(),
        }
    }

    /// `AWS4-HMAC-SHA256-<kind>` string to sign: the scope, the previous
    /// signature, then `hashes` (hex, one per line).
    fn sign(&self, kind: &str, hashes: &str) -> String {
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256-{kind}\n{}\n{}\n{}\n{hashes}",
            self.amz_date, self.scope, self.prev
        );
        hex::encode(hmac(&self.key, string_to_sign.as_bytes()))
    }

    /// Check the signature of the chunk whose SHA-256 is `chunk_sha256`,
    /// and chain it for the next chunk.
    pub fn verify_chunk(&mut self, chunk_sha256: &[u8], signature: &str) -> bool {
        let hashes = format!("{EMPTY_SHA256}\n{}", hex::encode(chunk_sha256));
        let expected = self.sign("PAYLOAD", &hashes);
        if !signatures_match(&expected, signature) {
            return false;
        }
        self.prev = expected;
        true
    }

    /// A signer that signs, for the tests: the chunk or trailing headers
    /// after what has the signature `prev`.
    #[cfg(test)]
    pub fn sign_after(&self, prev: &str, kind: &str, data: &[u8]) -> String {
        let signer = Self {
            prev: prev.to_owned(),
            ..self.clone()
        };
        let hash = hex::encode(Sha256::digest(data));
        match kind {
            "chunk" => signer.sign("PAYLOAD", &format!("{EMPTY_SHA256}\n{hash}")),
            _ => signer.sign("TRAILER", &hash),
        }
    }

    /// Check the signature of the trailing headers, canonicalized as sorted
    /// `name:value\n` lines.
    pub fn verify_trailer(&self, canonical: &[u8], signature: &str) -> bool {
        let expected = self.sign("TRAILER", &hex::encode(Sha256::digest(canonical)));
        signatures_match(&expected, signature)
    }
}

/// Headers every request must sign, as AWS requires: `host` ties the
/// signature to the bucket (virtual-host addressing), and
/// `x-amz-content-sha256` ties it to the body.
pub const REQUIRED_SIGNED_HEADERS: [&str; 2] = ["host", "x-amz-content-sha256"];

/// The first header missing from `SignedHeaders`, if any: a required one, or
/// one of the request's `x-amz-*` headers. They change what a request does
/// (`x-amz-copy-source`), so AWS requires all of them, too.
pub fn missing_signed_header<'a>(auth: &AuthHeader, headers: &'a HeaderMap) -> Option<&'a str> {
    let amz = headers.keys().map(axum::http::HeaderName::as_str);
    REQUIRED_SIGNED_HEADERS
        .into_iter()
        .chain(amz.filter(|h| h.starts_with("x-amz-")))
        .find(|h| !auth.signed_headers.iter().any(|s| s == h))
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    /// The "GET Object" example from the AWS S3 `SigV4` documentation.
    #[test]
    fn aws_documentation_example() {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let mut headers = HeaderMap::new();
        headers.insert(
            "host",
            HeaderValue::from_static("examplebucket.s3.amazonaws.com"),
        );
        headers.insert("range", HeaderValue::from_static("bytes=0-9"));
        headers.insert(
            "x-amz-content-sha256",
            HeaderValue::from_static(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
        );
        headers.insert("x-amz-date", HeaderValue::from_static("20130524T000000Z"));
        let auth = parse_authorization(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,\
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,\
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
        )
        .unwrap();
        let req = RequestParts {
            method: &Method::GET,
            path: "/test.txt",
            query: "",
            headers: &headers,
        };
        let sig = expected_signature(&auth, &req, secret).unwrap();
        assert_eq!(sig, auth.signature);
        assert!(signatures_match(&sig, &auth.signature));
        assert!(!signatures_match(&sig, &"0".repeat(64)));
        assert!(!signatures_match(&sig, "short"));
        assert_eq!(missing_signed_header(&auth, &headers), None);
    }

    #[test]
    fn unsigned_host_or_payload_hash_is_rejected() {
        let auth = parse_authorization(
            "AWS4-HMAC-SHA256 Credential=AK/20130524/us-east-1/s3/aws4_request,\
             SignedHeaders=x-amz-content-sha256;x-amz-date,Signature=00",
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        assert_eq!(missing_signed_header(&auth, &headers), Some("host"));
        let auth = AuthHeader {
            signed_headers: vec!["host".into(), "x-amz-date".into()],
            ..auth
        };
        assert_eq!(
            missing_signed_header(&auth, &headers),
            Some("x-amz-content-sha256")
        );
        let auth = AuthHeader {
            signed_headers: vec!["host".into(), "x-amz-content-sha256".into()],
            ..auth
        };
        headers.insert("range", HeaderValue::from_static("bytes=0-9"));
        assert_eq!(missing_signed_header(&auth, &headers), None);
        headers.insert("x-amz-meta-k", HeaderValue::from_static("v"));
        assert_eq!(missing_signed_header(&auth, &headers), Some("x-amz-meta-k"));
    }

    #[test]
    fn query_is_sorted_and_encoded() {
        assert_eq!(
            canonical_query("prefix=a%2Fb&list-type=2&delimiter=%2F"),
            "delimiter=%2F&list-type=2&prefix=a%2Fb"
        );
        assert_eq!(canonical_query("uploads"), "uploads=");
    }

    /// The model is `proofs/Ownlab/Sigv4.lean`.
    #[test]
    fn canonical_requests_match_the_model() {
        let vectors = include_str!("../testdata/canonical.txt");
        for case in vectors.split("request ").skip(1) {
            let mut lines = case.lines();
            let request: Vec<&str> = lines.next().unwrap().split(' ').collect();
            let mut headers = HeaderMap::new();
            let mut auth = AuthHeader {
                access_key: String::new(),
                date: String::new(),
                region: String::new(),
                service: String::new(),
                signed_headers: Vec::new(),
                signature: String::new(),
            };
            for line in lines {
                let (kind, text) = line.split_once(' ').unwrap();
                match kind {
                    "signed" => auth.signed_headers = text.split(';').map(str::to_owned).collect(),
                    "header" => {
                        let (name, value) = text.split_once(':').unwrap();
                        let value = value.replace("\\t", "\t");
                        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
                        let name: axum::http::HeaderName = name.parse().unwrap();
                        headers.append(name, value);
                    }
                    "canonical" => {
                        let req = RequestParts {
                            method: &request[0].parse().unwrap(),
                            path: request[1],
                            query: request[2],
                            headers: &headers,
                        };
                        let got = canonical_request(&auth.signed_headers, &req);
                        let expected = (text != "none")
                            .then(|| text.replace("\\n", "\n").replace("\\t", "\t"));
                        assert_eq!(got, expected, "case {case}");
                    }
                    "enough" => assert_eq!(
                        missing_signed_header(&auth, &headers).is_none().to_string(),
                        text,
                        "case {case}"
                    ),
                    other => panic!("{other}"),
                }
            }
        }
    }
}
