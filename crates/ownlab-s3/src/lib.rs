//! S3-compatible object storage.
//!
//! Supports the subset of S3 that SDKs and common tools use: `ListBuckets`,
//! `HeadBucket`, `ListObjects(V2)`, `GetObject` (with ranges), `HeadObject`,
//! `PutObject`, `CopyObject`, `DeleteObject(s)`, and multipart uploads
//! (including `UploadPartCopy`).
//! Requests must be signed with `SigV4` (header auth). Bodies are verified
//! against the signed `x-amz-content-sha256`: a SHA-256 of the body, or for
//! `aws-chunked` bodies (see `chunked.rs`) a chain of chunk and trailer
//! signatures; `UNSIGNED-PAYLOAD` and `STREAMING-UNSIGNED-PAYLOAD-TRAILER`
//! bodies are accepted as they are.
//!
//! Workloads never hold long-lived keys: the metadata service issues
//! temporary credentials bound to the instance's address and its grants,
//! and every request is authorized against the grants in daemon state, so
//! revoking a grant takes effect immediately.
//!
//! Buckets are addressed path-style (`/bucket/key`) or virtual-host style
//! (`bucket.s3.ownlab.internal`). Workload credentials see only their
//! project's buckets. Admin credentials address `<project>.<bucket>`, or a
//! bare `<bucket>` in the `default` project.

mod chunked;
mod sigv4;
pub mod store;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::TryStreamExt;
use md5::Md5;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio_util::io::{ReaderStream, StreamReader};

use store::Precondition;
pub use store::Store;

/// Region reported to clients (any region in the signature scope works).
pub const REGION: &str = "us-east-1";
const MAX_OBJECT: u64 = 5 << 30;
const VIRTUAL_HOST_SUFFIX: &str = ".s3.ownlab.internal";

/// A bucket permission held by a workload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub bucket: String,
    pub read: bool,
    pub write: bool,
}

#[derive(Debug, Clone)]
pub enum Principal {
    /// The operator: every bucket in every project.
    Admin,
    /// A workload instance.
    Workload {
        project: String,
        /// Requests must come from this address.
        source: Option<Ipv4Addr>,
        grants: Vec<Grant>,
    },
}

#[derive(Debug, Clone)]
pub struct Credential {
    pub secret: String,
    pub session_token: Option<String>,
    pub principal: Principal,
}

/// Daemon state the S3 server consults on every request.
pub trait Backend: Send + Sync + 'static {
    fn credential(&self, access_key: &str) -> Option<Credential>;
    fn bucket_exists(&self, project: &str, bucket: &str) -> bool;
    /// Every bucket as (project, bucket).
    fn buckets(&self) -> Vec<(String, String)>;
    /// How much may be stored in the bucket. No limit by default.
    fn quota(&self, _project: &str, _bucket: &str) -> Quota {
        Quota::default()
    }
}

/// The most bytes that may be stored: in one bucket, and in all buckets of its
/// project together, with those in the trash.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Quota {
    pub bucket: Option<u64>,
    pub project: Option<u64>,
}

struct AppState {
    backend: Arc<dyn Backend>,
    store: Store,
}

type Shared = Arc<AppState>;

/// The S3 router. Serve with `into_make_service_with_connect_info`.
pub fn router(backend: Arc<dyn Backend>, store: Store) -> Router {
    Router::new()
        .fallback(handle)
        .with_state(Arc::new(AppState { backend, store }))
}

// ---------------------------------------------------------------------------
// Errors and XML
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct S3Error {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl S3Error {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
    fn denied(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "AccessDenied", msg)
    }
    fn no_bucket() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "NoSuchBucket",
            "The specified bucket does not exist",
        )
    }
    fn no_key() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "NoSuchKey",
            "The specified key does not exist.",
        )
    }
    fn precondition_failed() -> Self {
        Self::new(
            StatusCode::PRECONDITION_FAILED,
            "PreconditionFailed",
            "At least one of the pre-conditions you specified did not hold",
        )
    }
    fn bad(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "InvalidRequest", msg)
    }
    fn too_large(limit: u64) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "EntityTooLarge",
            format!("objects and parts are limited to {limit} bytes"),
        )
    }
    fn storage_full(e: &std::io::Error) -> Self {
        Self::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "InsufficientStorage",
            e.to_string(),
        )
    }
    fn over_quota(e: &std::io::Error) -> Self {
        Self::new(StatusCode::FORBIDDEN, "QuotaExceeded", e.to_string())
    }
    fn internal(e: impl std::fmt::Display) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            e.to_string(),
        )
    }
}

impl IntoResponse for S3Error {
    fn into_response(self) -> Response {
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{}</Code><Message>{}</Message></Error>",
            self.code,
            esc(&self.message)
        );
        (
            self.status,
            [(header::CONTENT_TYPE, "application/xml")],
            body,
        )
            .into_response()
    }
}

type S3Result = Result<Response, S3Error>;

fn esc(s: &str) -> std::borrow::Cow<'_, str> {
    quick_xml::escape::escape(s)
}

fn xml(body: impl std::fmt::Display) -> Response {
    let full = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{body}");
    ([(header::CONTENT_TYPE, "application/xml")], full).into_response()
}

fn iso8601(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

fn http_date(t: OffsetDateTime) -> String {
    httpdate::fmt_http_date(t.into())
}

// ---------------------------------------------------------------------------
// Request handling
// ---------------------------------------------------------------------------

/// The authenticated caller and the resolved target.
struct Ctx {
    principal: Principal,
    /// (project, bucket) if the request names a bucket.
    bucket: Option<(String, String)>,
    key: Option<String>,
    query: BTreeMap<String, String>,
    /// Verifies chunk signatures of a signed `aws-chunked` body.
    signer: Option<sigv4::ChunkSigner>,
}

/// A request's parameters. Of one that is given more than once, the last in
/// order of value counts: the signature doesn't cover the order they are in.
fn parse_query(raw: &str) -> BTreeMap<String, String> {
    let mut pairs: Vec<(String, String)> = raw
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            let dec = |s: &str| percent_decode_str(s).decode_utf8_lossy().into_owned();
            (dec(k), dec(v))
        })
        .collect();
    pairs.sort();
    pairs.into_iter().collect()
}

fn peer_v4(addr: SocketAddr) -> Option<Ipv4Addr> {
    match addr.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

fn authenticate(
    s: &AppState,
    peer: SocketAddr,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
) -> Result<(Principal, Option<sigv4::ChunkSigner>), S3Error> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(sigv4::parse_authorization)
        .ok_or_else(|| S3Error::denied("requests must be signed with AWS Signature Version 4"))?;
    if let Some(h) = sigv4::missing_signed_header(&auth, headers) {
        return Err(S3Error::denied(format!("the {h} header must be signed")));
    }
    let cred = s.backend.credential(&auth.access_key).ok_or_else(|| {
        S3Error::new(
            StatusCode::FORBIDDEN,
            "InvalidAccessKeyId",
            "unknown or expired access key",
        )
    })?;

    let req = sigv4::RequestParts {
        method,
        path,
        query,
        headers,
    };
    let expected = sigv4::expected_signature(&auth, &req, &cred.secret).ok_or_else(|| {
        S3Error::denied("missing x-amz-date, or a signed header is repeated or not text")
    })?;
    if !sigv4::signatures_match(&expected, &auth.signature) {
        return Err(S3Error::new(
            StatusCode::FORBIDDEN,
            "SignatureDoesNotMatch",
            "signature mismatch",
        ));
    }

    // Clock skew.
    let amz_date = headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let fmt = time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
    let when = time::PrimitiveDateTime::parse(amz_date, &fmt)
        .map_err(|_| S3Error::denied("bad x-amz-date"))?;
    if (when.assume_utc() - OffsetDateTime::now_utc()).abs() > time::Duration::minutes(15) {
        return Err(S3Error::new(
            StatusCode::FORBIDDEN,
            "RequestTimeTooSkewed",
            "request time too skewed",
        ));
    }

    if let Some(token) = &cred.session_token {
        let given = headers
            .get("x-amz-security-token")
            .and_then(|v| v.to_str().ok());
        if given != Some(token.as_str()) {
            return Err(S3Error::new(
                StatusCode::FORBIDDEN,
                "InvalidToken",
                "missing or wrong session token",
            ));
        }
    }
    if let Principal::Workload {
        source: Some(ip), ..
    } = &cred.principal
        && peer_v4(peer) != Some(*ip)
    {
        return Err(S3Error::denied("credentials are bound to another instance"));
    }
    // A signed aws-chunked body chains its chunk signatures from this
    // request's (verified) signature.
    let signer = match payload_mode(headers)? {
        sigv4::Payload::Streaming { signed: true, .. } => {
            Some(sigv4::ChunkSigner::new(&auth, amz_date, &cred.secret))
        }
        _ => None,
    };
    Ok((cred.principal, signer))
}

/// S3's limit on the length of an object key, in bytes of UTF-8.
const MAX_KEY_LEN: usize = 1024;

/// Percent-decode part of a request. S3 names are UTF-8; decoding invalid
/// sequences lossily would map different keys onto the same object.
fn decode(s: &str) -> Result<String, S3Error> {
    percent_decode_str(s)
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| {
            S3Error::new(
                StatusCode::BAD_REQUEST,
                "InvalidURI",
                "Couldn't parse the specified URI: it is not valid UTF-8.",
            )
        })
}

/// Check an object key, as S3 does.
fn check_key(key: &str) -> Result<(), S3Error> {
    if key.len() > MAX_KEY_LEN {
        return Err(S3Error::new(
            StatusCode::BAD_REQUEST,
            "KeyTooLongError",
            "Your key is too long",
        ));
    }
    Ok(())
}

/// Split the request into bucket and key (virtual-host or path style).
/// Only the `/` separating the key from the host or bucket is removed:
/// further slashes belong to the key (`/b//k` is the key `/k`).
fn target(headers: &HeaderMap, path: &str) -> Result<(Option<String>, Option<String>), S3Error> {
    let decoded = decode(path)?;
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    let host = host.split(':').next().unwrap_or_default();
    let rest = decoded.strip_prefix('/').unwrap_or(&decoded);
    let (bucket, key) = if let Some(bucket) = host
        .strip_suffix(VIRTUAL_HOST_SUFFIX)
        .filter(|b| !b.is_empty())
    {
        (Some(bucket), rest)
    } else {
        match rest.split_once('/') {
            Some((b, k)) => (Some(b), k),
            None if rest.is_empty() => (None, ""),
            None => (Some(rest), ""),
        }
    };
    let key = (!key.is_empty()).then(|| key.to_owned());
    if let Some(k) = &key {
        check_key(k)?;
    }
    Ok((bucket.map(str::to_owned), key))
}

fn resolve_bucket(principal: &Principal, name: &str) -> (String, String) {
    match principal {
        Principal::Workload { project, .. } => (project.clone(), name.to_owned()),
        Principal::Admin => match name.split_once('.') {
            Some((p, b)) => (p.to_owned(), b.to_owned()),
            None => ("default".to_owned(), name.to_owned()),
        },
    }
}

fn authorize(ctx: &Ctx, write: bool) -> Result<(), S3Error> {
    let Principal::Workload { grants, .. } = &ctx.principal else {
        return Ok(());
    };
    let Some((_, bucket)) = &ctx.bucket else {
        return Ok(());
    };
    let ok = grants
        .iter()
        .any(|g| g.bucket == *bucket && if write { g.write } else { g.read });
    if ok {
        Ok(())
    } else {
        Err(S3Error::denied(format!(
            "no {} grant for bucket {bucket}",
            if write { "write" } else { "read" }
        )))
    }
}

async fn handle(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    match dispatch(&s, peer, req).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn dispatch(s: &Shared, peer: SocketAddr, req: Request) -> S3Result {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let raw_query = req.uri().query().unwrap_or_default().to_owned();
    let headers = req.headers().clone();

    let (principal, signer) = authenticate(s, peer, &method, &path, &raw_query, &headers)?;
    let (bucket_name, key) = target(&headers, &path)?;
    let bucket = bucket_name
        .as_deref()
        .map(|b| resolve_bucket(&principal, b));
    let ctx = Ctx {
        principal,
        bucket,
        key,
        query: parse_query(&raw_query),
        signer,
    };

    let Some((project, bucket)) = ctx.bucket.clone() else {
        return if method == Method::GET {
            Ok(list_buckets(s, &ctx))
        } else {
            Err(S3Error::bad("missing bucket"))
        };
    };
    // Don't reveal which buckets exist to workloads without a grant.
    if let Principal::Workload { grants, .. } = &ctx.principal
        && !grants.iter().any(|g| g.bucket == bucket)
    {
        return Err(S3Error::denied(format!("no grant for bucket {bucket}")));
    }
    if !s.backend.bucket_exists(&project, &bucket) {
        return Err(S3Error::no_bucket());
    }

    let body = req.into_body();
    match (&method, ctx.key.clone()) {
        (&Method::HEAD, None) => {
            authorize(&ctx, false)?;
            Ok(StatusCode::OK.into_response())
        }
        (&Method::GET, None) => {
            authorize(&ctx, false)?;
            if ctx.query.contains_key("location") {
                return Ok(xml(format!(
                    "<LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{REGION}</LocationConstraint>"
                )));
            }
            if ctx.query.contains_key("versioning") {
                return Ok(xml(
                    "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/>",
                ));
            }
            list_objects(s, &ctx, &project, &bucket).await
        }
        (&Method::PUT, None) => Err(S3Error::denied(
            "create buckets with `ownlab bucket create`",
        )),
        (&Method::DELETE, None) => Err(S3Error::denied("delete buckets with `ownlab bucket rm`")),
        (&Method::POST, None) if ctx.query.contains_key("delete") => {
            authorize(&ctx, true)?;
            delete_objects(s, &project, &bucket, &headers, ctx.signer.clone(), body).await
        }
        (&Method::GET | &Method::HEAD, Some(key)) => {
            authorize(&ctx, false)?;
            refuse_subresources(&ctx)?;
            if ctx.query.contains_key("uploadId") {
                return Err(unsupported("listing the parts of an upload"));
            }
            get_object(s, &project, &bucket, &key, &headers, method == Method::HEAD).await
        }
        (&Method::PUT, Some(key)) => {
            authorize(&ctx, true)?;
            refuse_subresources(&ctx)?;
            // An unreadable source is an error: ignoring the header would
            // store the copy request's empty body.
            let source = headers
                .get("x-amz-copy-source")
                .map(|v| {
                    v.to_str()
                        .map_err(|_| S3Error::bad("bad x-amz-copy-source"))
                })
                .transpose()?;
            let upload = (ctx.query.get("partNumber"), ctx.query.get("uploadId"));
            if let (Some(n), Some(id)) = upload {
                let n: u32 = n.parse().map_err(|_| S3Error::bad("bad partNumber"))?;
                if let Some(src) = source {
                    return upload_part_copy(
                        s, &ctx, &project, &bucket, &key, id, n, src, &headers,
                    )
                    .await;
                }
                return upload_part(
                    s,
                    &project,
                    &bucket,
                    &key,
                    id,
                    n,
                    &headers,
                    ctx.signer.clone(),
                    body,
                )
                .await;
            }
            if upload != (None, None) {
                return Err(S3Error::bad("a part needs a partNumber and an uploadId"));
            }
            if let Some(src) = source {
                return copy_object(s, &ctx, &project, &bucket, &key, src, &headers).await;
            }
            put_object(
                s,
                &project,
                &bucket,
                &key,
                &headers,
                ctx.signer.clone(),
                body,
            )
            .await
        }
        (&Method::DELETE, Some(key)) => {
            authorize(&ctx, true)?;
            refuse_subresources(&ctx)?;
            if let Some(id) = ctx.query.get("uploadId") {
                check_upload(s, &project, &bucket, &key, id).await?;
                s.store
                    .abort_upload(&project, &bucket, id)
                    .await
                    .map_err(S3Error::internal)?;
            } else {
                s.store
                    .delete(&project, &bucket, &key)
                    .await
                    .map_err(S3Error::internal)?;
            }
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        (&Method::POST, Some(key)) => {
            authorize(&ctx, true)?;
            if ctx.query.contains_key("uploads") {
                create_upload(s, &project, &bucket, &key, &headers).await
            } else if let Some(id) = ctx.query.get("uploadId") {
                complete_upload(
                    s,
                    &project,
                    &bucket,
                    &key,
                    id,
                    &headers,
                    ctx.signer.clone(),
                    body,
                )
                .await
            } else {
                Err(S3Error::bad("unsupported POST"))
            }
        }
        _ => Err(unsupported("this operation")),
    }
}

/// What an object has besides its data, going by a request's parameters.
const SUBRESOURCES: [&str; 9] = [
    "acl",
    "attributes",
    "encryption",
    "legal-hold",
    "renameObject",
    "restore",
    "retention",
    "tagging",
    "torrent",
];

/// Refuse requests for those: they aren't for the object itself, which would
/// be overwritten with its tags, or deleted in place of them.
fn refuse_subresources(ctx: &Ctx) -> Result<(), S3Error> {
    match SUBRESOURCES.iter().find(|s| ctx.query.contains_key(**s)) {
        Some(s) => Err(unsupported(&format!("`{s}`"))),
        None => Ok(()),
    }
}

fn unsupported(what: &str) -> S3Error {
    S3Error::new(
        StatusCode::NOT_IMPLEMENTED,
        "NotImplemented",
        format!("{what} isn't supported"),
    )
}

fn list_buckets(s: &AppState, ctx: &Ctx) -> Response {
    let visible: Vec<String> = s
        .backend
        .buckets()
        .into_iter()
        .filter_map(|(p, b)| match &ctx.principal {
            Principal::Admin => Some(if p == "default" {
                b
            } else {
                format!("{p}.{b}")
            }),
            Principal::Workload {
                project, grants, ..
            } => (p == *project && grants.iter().any(|g| g.bucket == b)).then_some(b),
        })
        .collect();
    let now = iso8601(OffsetDateTime::now_utc());
    let items = visible.iter().fold(String::new(), |mut acc, b| {
        let _ = write!(
            acc,
            "<Bucket><Name>{}</Name><CreationDate>{now}</CreationDate></Bucket>",
            esc(b)
        );
        acc
    });
    xml(format!(
        "<ListAllMyBucketsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Owner><ID>ownlab</ID><DisplayName>ownlab</DisplayName></Owner><Buckets>{items}</Buckets></ListAllMyBucketsResult>"
    ))
}

/// What `encoding-type=url` leaves unencoded in listings. The SDKs decode
/// these fields with `unquote_plus`, so `+` and space must be encoded.
const LISTING_URL_SAFE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'/');

/// Opaque v2 continuation token for "list after `marker`". Hex keeps it
/// valid XML whatever the key contains.
fn continuation_token(marker: &str) -> String {
    hex::encode(marker)
}

fn parse_continuation_token(token: &str) -> Result<String, S3Error> {
    hex::decode(token)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| {
            S3Error::new(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                "The continuation token provided is incorrect",
            )
        })
}

async fn list_objects(s: &AppState, ctx: &Ctx, project: &str, bucket: &str) -> S3Result {
    let q = &ctx.query;
    let v2 = q.get("list-type").is_some_and(|v| v == "2");
    // Keys may hold characters XML 1.0 can't carry, escaped or not; with
    // `encoding-type=url` (which the AWS SDKs always send) they are
    // percent-encoded instead.
    let url_encoded = match q.get("encoding-type").map(String::as_str) {
        None => false,
        Some("url") => true,
        Some(_) => {
            return Err(S3Error::new(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                "Invalid Encoding Method specified in Request",
            ));
        }
    };
    let field = |v: &str| -> String {
        if url_encoded {
            utf8_percent_encode(v, LISTING_URL_SAFE).to_string()
        } else {
            esc(v).into_owned()
        }
    };
    let prefix = q.get("prefix").cloned().unwrap_or_default();
    let delimiter = q.get("delimiter").cloned();
    let max_keys: usize = q
        .get("max-keys")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000)
        .min(1000);
    let start_after = q.get("start-after").cloned();
    let after = if v2 {
        match q.get("continuation-token") {
            Some(t) => Some(parse_continuation_token(t)?),
            None => start_after.clone(),
        }
    } else {
        q.get("marker").cloned()
    };
    let listing = s
        .store
        .list(
            project,
            bucket,
            &prefix,
            delimiter.as_deref(),
            after.as_deref(),
            max_keys,
        )
        .await
        .map_err(S3Error::internal)?;

    let mut out = String::new();
    let root = "ListBucketResult";
    out.push_str(&format!(
        "<{root} xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
    ));
    out.push_str(&format!(
        "<Name>{}</Name><Prefix>{}</Prefix>",
        esc(bucket),
        field(&prefix)
    ));
    if let Some(d) = &delimiter {
        out.push_str(&format!("<Delimiter>{}</Delimiter>", field(d)));
    }
    if url_encoded {
        out.push_str("<EncodingType>url</EncodingType>");
    }
    out.push_str(&format!(
        "<MaxKeys>{max_keys}</MaxKeys><IsTruncated>{}</IsTruncated>",
        listing.truncated
    ));
    if v2 {
        out.push_str(&format!(
            "<KeyCount>{}</KeyCount>",
            listing.objects.len() + listing.common_prefixes.len()
        ));
        if let Some(t) = q.get("continuation-token") {
            out.push_str(&format!(
                "<ContinuationToken>{}</ContinuationToken>",
                esc(t)
            ));
        }
        if let Some(sa) = &start_after {
            out.push_str(&format!("<StartAfter>{}</StartAfter>", field(sa)));
        }
        if let Some(next) = &listing.next_marker {
            out.push_str(&format!(
                "<NextContinuationToken>{}</NextContinuationToken>",
                continuation_token(next)
            ));
        }
    } else {
        out.push_str(&format!(
            "<Marker>{}</Marker>",
            field(after.as_deref().unwrap_or_default())
        ));
        if let Some(next) = &listing.next_marker {
            out.push_str(&format!("<NextMarker>{}</NextMarker>", field(next)));
        }
    }
    for o in &listing.objects {
        out.push_str(&format!(
            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
            field(&o.key),
            iso8601(o.last_modified),
            esc(&o.etag),
            o.size
        ));
    }
    for p in &listing.common_prefixes {
        out.push_str(&format!(
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            field(p)
        ));
    }
    out.push_str(&format!("</{root}>"));
    Ok(xml(out))
}

/// Parse `Range: bytes=a-b` against `size`.
fn parse_range(value: &str, size: u64) -> Option<(u64, u64)> {
    let spec = value.strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    // Either may be left out, but one that can't be read is no range at all.
    let number = |s: &str| match s {
        "" => Some(None),
        s => s.parse().ok().map(Some),
    };
    range_of(number(a)?, number(b)?, size)
}

/// The first and last byte to read of an object of `size` bytes, asked for
/// as `first-last`, `first-`, or `-count` (from its end).
fn range_of(a: Option<u64>, b: Option<u64>, size: u64) -> Option<(u64, u64)> {
    let last = size.checked_sub(1)?;
    let (start, end) = match (a, b) {
        (None, count) => (size.saturating_sub(count?), last),
        (Some(start), None) => (start, last),
        (Some(start), Some(end)) => (start, end.min(last)),
    };
    (start <= end && start < size).then_some((start, end))
}

async fn get_object(
    s: &AppState,
    project: &str,
    bucket: &str,
    key: &str,
    headers: &HeaderMap,
    head_only: bool,
) -> S3Result {
    // Metadata and data are read as a pair, so a concurrent overwrite can't
    // make the body disagree with Content-Length.
    let (meta, mut file) = s
        .store
        .open_object(project, bucket, key)
        .await
        .ok_or_else(S3Error::no_key)?;
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(|r| {
            parse_range(r, meta.size).ok_or_else(|| {
                S3Error::new(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "InvalidRange",
                    "invalid range",
                )
            })
        })
        .transpose()?;

    let (status, start, len) = match range {
        Some((a, b)) => (StatusCode::PARTIAL_CONTENT, a, b - a + 1),
        None => (StatusCode::OK, 0, meta.size),
    };
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, &meta.content_type)
        .header(header::CONTENT_LENGTH, len)
        .header(header::ETAG, &meta.etag)
        .header(header::LAST_MODIFIED, http_date(meta.last_modified))
        .header(header::ACCEPT_RANGES, "bytes");
    if let Some((a, b)) = range {
        builder = builder.header(
            header::CONTENT_RANGE,
            format!("bytes {a}-{b}/{}", meta.size),
        );
    }
    for (k, v) in &meta.user_metadata {
        if let Ok(v) = HeaderValue::from_str(v) {
            builder = builder.header(format!("x-amz-meta-{k}"), v);
        }
    }
    if head_only {
        return builder.body(Body::empty()).map_err(S3Error::internal);
    }
    file.seek(std::io::SeekFrom::Start(start))
        .await
        .map_err(S3Error::internal)?;
    let stream = ReaderStream::new(file.take(len));
    builder
        .body(Body::from_stream(stream))
        .map_err(S3Error::internal)
}

fn too_large() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::FileTooLarge, "object too large")
}

/// What an upload takes of its bucket's and its project's quota. It counts
/// until this is dropped, which mustn't be before what was uploaded is among
/// the objects (or parts): several uploads at once stay within the quota
/// together.
#[derive(Debug)]
struct Room {
    store: Store,
    project: String,
    bucket: String,
    quota: Quota,
    /// Stored already, in the bucket and in the project.
    used: (u64, u64),
    taken: u64,
}

impl Room {
    async fn new(s: &AppState, project: &str, bucket: &str) -> Result<Self, S3Error> {
        let mut room = Self {
            store: s.store.clone(),
            project: project.to_owned(),
            bucket: bucket.to_owned(),
            quota: s.backend.quota(project, bucket),
            used: (0, 0),
            taken: 0,
        };
        room.used = room.stored().await.map_err(S3Error::internal)?;
        Ok(room)
    }

    async fn stored(&self) -> anyhow::Result<(u64, u64)> {
        let (p, b) = (&self.project, &self.bucket);
        Ok((
            match self.quota.bucket {
                Some(_) => self.store.bucket_size(p, b).await?,
                None => 0,
            },
            match self.quota.project {
                Some(_) => self.store.project_size(p).await?,
                None => 0,
            },
        ))
    }

    fn check(&self, received: (u64, u64), used: (u64, u64)) -> std::io::Result<()> {
        for (quota, n, whose) in [
            (self.quota.bucket, received.0 + used.0, "the bucket"),
            (self.quota.project, received.1 + used.1, "the project"),
        ] {
            if quota.is_some_and(|q| n > q) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::QuotaExceeded,
                    format!("this is more than {whose} may still store"),
                ));
            }
        }
        Ok(())
    }

    /// Take `bytes` more.
    fn take(&mut self, bytes: u64) -> std::io::Result<()> {
        if self.quota == Quota::default() {
            return Ok(());
        }
        self.store
            .receiving(&self.project, &self.bucket, bytes, false);
        self.taken += bytes;
        let received = self.store.being_received(&self.project, &self.bucket);
        self.check(received, self.used)
    }

    /// Whether there is still room, now that all has been received: others
    /// may have finished meanwhile.
    async fn confirm(&self) -> Result<(), S3Error> {
        // In this order: one that finishes in between counts twice, not never.
        let received = self.store.being_received(&self.project, &self.bucket);
        let used = self.stored().await.map_err(S3Error::internal)?;
        self.check(received, used)
            .map_err(|e| S3Error::over_quota(&e))
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        if self.taken > 0 {
            self.store
                .receiving(&self.project, &self.bucket, self.taken, true);
        }
    }
}

/// A received request body on disk.
#[derive(Debug)]
struct Received {
    staged: store::Staged,
    size: u64,
    sha256: String,
    md5: String,
}

/// Received body bytes: hashed, counted, and written to the staging file.
struct BodySink {
    file: tokio::fs::File,
    sha: Sha256,
    md: Md5,
    size: u64,
    limit: u64,
    store: Store,
    room: Option<Room>,
}

impl BodySink {
    fn new(s: &AppState, file: tokio::fs::File, limit: u64, room: Option<Room>) -> Self {
        Self {
            file,
            sha: Sha256::new(),
            md: Md5::new(),
            size: 0,
            limit,
            store: s.store.clone(),
            room,
        }
    }

    /// Write everything `reader` yields (without flushing the file).
    async fn write_all(&mut self, reader: &mut (impl AsyncRead + Unpin)) -> std::io::Result<()> {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            chunked::Sink::write(self, &buf[..n]).await?;
        }
    }
}

/// How often a body being received checks for free space, in bytes.
const SPACE_CHECK: u64 = 64 << 20;

impl chunked::Sink for BodySink {
    async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        let before = self.size;
        self.size += data.len() as u64;
        if before == 0 || before / SPACE_CHECK != self.size / SPACE_CHECK {
            self.store.check_space()?;
        }
        if self.size > self.limit {
            return Err(too_large());
        }
        if let Some(room) = &mut self.room {
            room.take(data.len() as u64)?;
        }
        self.sha.update(data);
        self.md.update(data);
        self.file.write_all(data).await
    }
}

/// Stream the body of an object or part to a staging file, if there is room
/// for it. What is returned with it has to be kept until it is stored.
async fn receive(
    s: &AppState,
    (project, bucket): (&str, &str),
    headers: &HeaderMap,
    signer: Option<sigv4::ChunkSigner>,
    body: Body,
) -> Result<(Received, Room), S3Error> {
    let mut room = Some(Room::new(s, project, bucket).await?);
    let received = receive_into(s, headers, signer, body, MAX_OBJECT, &mut room).await?;
    let room = room.ok_or_else(|| S3Error::internal("the body wasn't counted"))?;
    room.confirm().await?;
    Ok((received, room))
}

/// The declared payload mode. Requests from clients always sign
/// `x-amz-content-sha256` (see [`authenticate`]), so it is present.
fn payload_mode(headers: &HeaderMap) -> Result<sigv4::Payload<'_>, S3Error> {
    let Some(value) = headers.get("x-amz-content-sha256") else {
        return Ok(sigv4::Payload::Unsigned);
    };
    value
        .to_str()
        .ok()
        .and_then(sigv4::Payload::parse)
        .ok_or_else(|| {
            S3Error::new(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                "unsupported x-amz-content-sha256",
            )
        })
}

/// Stream a body that isn't stored to a staging file.
async fn receive_limited(
    s: &AppState,
    headers: &HeaderMap,
    signer: Option<sigv4::ChunkSigner>,
    body: Body,
    limit: u64,
) -> Result<Received, S3Error> {
    receive_into(s, headers, signer, body, limit, &mut None).await
}

/// Stream the body to a staging file, decoding `aws-chunked` if needed, and
/// verify the declared payload hash or chunk signatures.
async fn receive_into(
    s: &AppState,
    headers: &HeaderMap,
    signer: Option<sigv4::ChunkSigner>,
    body: Body,
    limit: u64,
    room: &mut Option<Room>,
) -> Result<Received, S3Error> {
    let payload = payload_mode(headers)?;
    let aws_chunked = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("aws-chunked"));
    // The body's framing comes from the signed payload mode alone. Taking
    // `Content-Encoding` (unsigned) into account as well would let a body
    // declared with a hash skip the hash check.
    let signer =
        match payload {
            sigv4::Payload::Streaming { signed: true, .. } => Some(signer.ok_or_else(|| {
                S3Error::denied("signed aws-chunked bodies need a signed request")
            })?),
            sigv4::Payload::Unsigned | sigv4::Payload::Sha256(_) if aws_chunked => {
                return Err(S3Error::bad(
                    "Content-Encoding: aws-chunked needs a STREAMING-* x-amz-content-sha256",
                ));
            }
            sigv4::Payload::Streaming { signed: false, .. }
            | sigv4::Payload::Unsigned
            | sigv4::Payload::Sha256(_) => None,
        };
    let chunked = matches!(payload, sigv4::Payload::Streaming { .. });
    let decoded_length = match headers.get("x-amz-decoded-content-length") {
        None => None,
        Some(v) => Some(
            v.to_str()
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| S3Error::bad("bad x-amz-decoded-content-length"))?,
        ),
    };

    let (staged, file) = s.store.stage().await.map_err(S3Error::internal)?;
    let reader = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other));
    let mut reader = BufReader::new(reader);
    let mut sink = BodySink::new(s, file, limit, room.take());

    let result: std::io::Result<()> = async {
        if chunked {
            chunked::decode(&mut reader, signer, &mut sink).await?;
            // The decoded length catches a body cut short at a chunk
            // boundary when the chunks aren't signed.
            if let Some(expected) = decoded_length
                && expected != sink.size
            {
                return Err(chunked::bad(&format!(
                    "decoded {} bytes, x-amz-decoded-content-length says {expected}",
                    sink.size
                )));
            }
        } else {
            sink.write_all(&mut reader).await?;
        }
        sink.file.flush().await
    }
    .await;

    if let Err(e) = result {
        return Err(match e.kind() {
            std::io::ErrorKind::FileTooLarge => S3Error::too_large(limit),
            std::io::ErrorKind::StorageFull => S3Error::storage_full(&e),
            std::io::ErrorKind::QuotaExceeded => S3Error::over_quota(&e),
            std::io::ErrorKind::PermissionDenied => S3Error::new(
                StatusCode::FORBIDDEN,
                "SignatureDoesNotMatch",
                e.to_string(),
            ),
            _ => S3Error::bad(format!("reading body: {e}")),
        });
    }
    *room = sink.room.take();
    let sha256 = hex::encode(sink.sha.finalize());
    if let sigv4::Payload::Sha256(declared) = payload
        && !declared.eq_ignore_ascii_case(&sha256)
    {
        return Err(S3Error::new(
            StatusCode::BAD_REQUEST,
            "XAmzContentSHA256Mismatch",
            "payload hash mismatch",
        ));
    }
    Ok(Received {
        staged,
        size: sink.size,
        sha256,
        md5: hex::encode(sink.md.finalize()),
    })
}

fn user_metadata(headers: &HeaderMap) -> BTreeMap<String, String> {
    headers
        .iter()
        .filter_map(|(k, v)| {
            let name = k.as_str().strip_prefix("x-amz-meta-")?;
            Some((name.to_owned(), v.to_str().ok()?.to_owned()))
        })
        .collect()
}

fn content_type(headers: &HeaderMap) -> String {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_owned()
}

/// The condition a write is made under.
fn precondition(headers: &HeaderMap) -> Result<Precondition, S3Error> {
    let get = |name| headers.get(name).and_then(|v| v.to_str().ok());
    match (get(header::IF_NONE_MATCH), get(header::IF_MATCH)) {
        (None, None) => Ok(Precondition::None),
        (Some("*"), None) => Ok(Precondition::Absent),
        // Clients may leave the quotes out.
        (None, Some(etag)) => Ok(Precondition::Matches(format!(
            "\"{}\"",
            etag.trim_matches('"')
        ))),
        _ => Err(S3Error::new(
            StatusCode::NOT_IMPLEMENTED,
            "NotImplemented",
            "writes support If-None-Match: * or If-Match with an ETag",
        )),
    }
}

/// Make a received body the object `meta` describes.
async fn commit(
    s: &AppState,
    project: &str,
    bucket: &str,
    staged: store::Staged,
    meta: &store::ObjectMeta,
    precondition: Precondition,
) -> Result<(), S3Error> {
    s.store
        .commit(project, bucket, staged, meta, precondition)
        .await
        .map_err(S3Error::internal)?
        .then_some(())
        .ok_or_else(S3Error::precondition_failed)
}

async fn put_object(
    s: &AppState,
    project: &str,
    bucket: &str,
    key: &str,
    headers: &HeaderMap,
    signer: Option<sigv4::ChunkSigner>,
    body: Body,
) -> S3Result {
    let precondition = precondition(headers)?;
    let (r, _room) = receive(s, (project, bucket), headers, signer, body).await?;
    let meta = store::ObjectMeta {
        key: key.to_owned(),
        size: r.size,
        etag: format!("\"{}\"", r.md5),
        content_type: content_type(headers),
        last_modified: OffsetDateTime::now_utc(),
        user_metadata: user_metadata(headers),
        data: None,
    };
    commit(s, project, bucket, r.staged, &meta, precondition).await?;
    tracing::debug!(%project, %bucket, %key, size = r.size, sha256 = %r.sha256, "put object");
    Ok(([(header::ETAG, meta.etag)], StatusCode::OK).into_response())
}

/// Parse `x-amz-copy-source`: `[/]bucket/key[?versionId=...]`,
/// percent-encoded. The query is split off before decoding, since an
/// encoded `?` (`%3F`) belongs to the key.
fn copy_source(source: &str) -> Result<(String, String), S3Error> {
    let raw = source.split('?').next().unwrap_or_default();
    let decoded = decode(raw)?;
    let decoded = decoded.strip_prefix('/').unwrap_or(&decoded);
    let (bucket, key) = decoded
        .split_once('/')
        .filter(|(b, k)| !b.is_empty() && !k.is_empty())
        .ok_or_else(|| S3Error::bad("bad x-amz-copy-source"))?;
    check_key(key)?;
    Ok((bucket.to_owned(), key.to_owned()))
}

/// The (project, bucket, key) named by `x-amz-copy-source`, which the
/// caller must be allowed to read.
fn readable_copy_source(
    s: &AppState,
    ctx: &Ctx,
    source: &str,
) -> Result<(String, String, String), S3Error> {
    let (bucket, key) = copy_source(source)?;
    let (project, bucket) = resolve_bucket(&ctx.principal, &bucket);
    let src_ctx = Ctx {
        principal: ctx.principal.clone(),
        bucket: Some((project.clone(), bucket.clone())),
        key: None,
        query: BTreeMap::new(),
        signer: None,
    };
    authorize(&src_ctx, false)?;
    if !s.backend.bucket_exists(&project, &bucket) {
        return Err(S3Error::no_bucket());
    }
    Ok((project, bucket, key))
}

async fn copy_object(
    s: &AppState,
    ctx: &Ctx,
    project: &str,
    bucket: &str,
    key: &str,
    source: &str,
    headers: &HeaderMap,
) -> S3Result {
    let precondition = precondition(headers)?;
    let (src_project, src_bucket, src_key) = readable_copy_source(s, ctx, source)?;
    let meta = s
        .store
        .head(&src_project, &src_bucket, &src_key)
        .await
        .ok_or_else(S3Error::no_key)?;
    let mut room = Room::new(s, project, bucket).await?;
    room.take(meta.size).map_err(|e| S3Error::over_quota(&e))?;
    let staged = s
        .store
        .stage_copy(&src_project, &src_bucket, &meta)
        .await
        .map_err(|e| {
            let missing = e
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound);
            if missing {
                S3Error::no_key()
            } else {
                S3Error::internal(e)
            }
        })?;
    let new_meta = store::ObjectMeta {
        key: key.to_owned(),
        last_modified: OffsetDateTime::now_utc(),
        ..meta
    };
    room.confirm().await?;
    commit(s, project, bucket, staged, &new_meta, precondition).await?;
    drop(room);
    Ok(xml(format!(
        "<CopyObjectResult><LastModified>{}</LastModified><ETag>{}</ETag></CopyObjectResult>",
        iso8601(new_meta.last_modified),
        esc(&new_meta.etag)
    )))
}

/// `DeleteObjects` request body.
#[derive(Debug, serde::Deserialize)]
struct DeleteRequest {
    #[serde(rename = "Object", default)]
    objects: Vec<DeleteObject>,
    #[serde(rename = "Quiet", default)]
    quiet: bool,
}

#[derive(Debug, serde::Deserialize)]
struct DeleteObject {
    #[serde(rename = "Key")]
    key: String,
}

/// `CompleteMultipartUpload` request body.
#[derive(Debug, serde::Deserialize)]
struct CompleteRequest {
    #[serde(rename = "Part", default)]
    parts: Vec<CompletePart>,
}

#[derive(Debug, serde::Deserialize)]
struct CompletePart {
    #[serde(rename = "PartNumber")]
    number: u32,
    #[serde(rename = "ETag")]
    etag: Option<String>,
}

fn parse_xml<T: serde::de::DeserializeOwned>(body: &str) -> Result<T, S3Error> {
    quick_xml::de::from_str(body).map_err(|e| {
        S3Error::new(
            StatusCode::BAD_REQUEST,
            "MalformedXML",
            format!("malformed XML: {e}"),
        )
    })
}

/// Receive an XML request body, verified like any other.
async fn receive_xml<T: serde::de::DeserializeOwned>(
    s: &AppState,
    headers: &HeaderMap,
    signer: Option<sigv4::ChunkSigner>,
    body: Body,
) -> Result<T, S3Error> {
    let received = receive_limited(s, headers, signer, body, 16 << 20).await?;
    parse_xml(
        &received
            .staged
            .read_to_string()
            .map_err(S3Error::internal)?,
    )
}

async fn delete_objects(
    s: &AppState,
    project: &str,
    bucket: &str,
    headers: &HeaderMap,
    signer: Option<sigv4::ChunkSigner>,
    body: Body,
) -> S3Result {
    let req: DeleteRequest = receive_xml(s, headers, signer, body).await?;
    let quiet = req.quiet;
    let mut out = String::from("<DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");
    for key in req.objects.into_iter().map(|o| o.key) {
        match s.store.delete(project, bucket, &key).await {
            Ok(()) if !quiet => {
                out.push_str(&format!("<Deleted><Key>{}</Key></Deleted>", esc(&key)));
            }
            Ok(()) => {}
            Err(e) => out.push_str(&format!(
                "<Error><Key>{}</Key><Code>InternalError</Code><Message>{}</Message></Error>",
                esc(&key),
                esc(&e.to_string())
            )),
        }
    }
    out.push_str("</DeleteResult>");
    Ok(xml(out))
}

async fn create_upload(
    s: &AppState,
    project: &str,
    bucket: &str,
    key: &str,
    headers: &HeaderMap,
) -> S3Result {
    let meta = store::UploadMeta {
        key: key.to_owned(),
        content_type: content_type(headers),
        user_metadata: user_metadata(headers),
    };
    let id = s
        .store
        .create_upload(project, bucket, &meta)
        .await
        .map_err(S3Error::internal)?;
    Ok(xml(format!(
        "<InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{id}</UploadId></InitiateMultipartUploadResult>",
        esc(bucket),
        esc(key)
    )))
}

/// The upload must exist and belong to `key`.
async fn check_upload(
    s: &AppState,
    project: &str,
    bucket: &str,
    key: &str,
    upload_id: &str,
) -> Result<(), S3Error> {
    match s.store.upload_meta(project, bucket, upload_id).await {
        Some(m) if m.key == key => Ok(()),
        _ => Err(S3Error::new(
            StatusCode::NOT_FOUND,
            "NoSuchUpload",
            "no such upload for this key",
        )),
    }
}

fn check_part(part: u32) -> Result<(), S3Error> {
    if !(1..=10_000).contains(&part) {
        return Err(S3Error::bad("partNumber must be 1..10000"));
    }
    Ok(())
}

async fn upload_part(
    s: &AppState,
    project: &str,
    bucket: &str,
    key: &str,
    upload_id: &str,
    part: u32,
    headers: &HeaderMap,
    signer: Option<sigv4::ChunkSigner>,
    body: Body,
) -> S3Result {
    check_part(part)?;
    check_upload(s, project, bucket, key, upload_id).await?;
    let (r, _room) = receive(s, (project, bucket), headers, signer, body).await?;
    s.store
        .put_part(project, bucket, upload_id, part, r.staged)
        .await
        .map_err(S3Error::internal)?;
    Ok(([(header::ETAG, format!("\"{}\"", r.md5))], StatusCode::OK).into_response())
}

/// Parse `x-amz-copy-source-range` against the source's `size` into its
/// first and last byte. Unlike `Range`, S3 takes only `bytes=a-b` here, with
/// both ends inside the object.
fn parse_copy_range(value: &str, size: u64) -> Result<(u64, u64), S3Error> {
    let invalid = |msg: String| S3Error::new(StatusCode::BAD_REQUEST, "InvalidArgument", msg);
    // `u64::from_str` would accept a leading `+`.
    let number = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    let (start, end) = value
        .strip_prefix("bytes=")
        .and_then(|spec| spec.split_once('-'))
        .and_then(|(a, b)| Some((number(a)?, number(b)?)))
        .ok_or_else(|| invalid("x-amz-copy-source-range must be bytes=first-last".into()))?;
    if start > end || end >= size {
        return Err(invalid(format!(
            "Range specified is not valid for source object of size: {size}"
        )));
    }
    Ok((start, end))
}

/// `UploadPartCopy`: store (a range of) an existing object as a part.
async fn upload_part_copy(
    s: &AppState,
    ctx: &Ctx,
    project: &str,
    bucket: &str,
    key: &str,
    upload_id: &str,
    part: u32,
    source: &str,
    headers: &HeaderMap,
) -> S3Result {
    check_part(part)?;
    let (src_project, src_bucket, src_key) = readable_copy_source(s, ctx, source)?;
    check_upload(s, project, bucket, key, upload_id).await?;
    let (meta, mut src) = s
        .store
        .open_object(&src_project, &src_bucket, &src_key)
        .await
        .ok_or_else(S3Error::no_key)?;
    let (start, len) = match headers.get("x-amz-copy-source-range") {
        Some(range) => {
            // A value that isn't text can't be a valid range either.
            let (a, b) = parse_copy_range(range.to_str().unwrap_or_default(), meta.size)?;
            (a, b - a + 1)
        }
        None => (0, meta.size),
    };
    // Refuse before copying gigabytes, not after.
    if len > MAX_OBJECT {
        return Err(S3Error::too_large(MAX_OBJECT));
    }

    let (staged, file) = s.store.stage().await.map_err(S3Error::internal)?;
    let room = Room::new(s, project, bucket).await?;
    let mut sink = BodySink::new(s, file, MAX_OBJECT, Some(room));
    let copied: std::io::Result<()> = async {
        src.seek(std::io::SeekFrom::Start(start)).await?;
        sink.write_all(&mut src.take(len)).await?;
        sink.file.flush().await
    }
    .await;
    copied.map_err(|e| match e.kind() {
        std::io::ErrorKind::StorageFull => S3Error::storage_full(&e),
        std::io::ErrorKind::QuotaExceeded => S3Error::over_quota(&e),
        _ => S3Error::internal(e),
    })?;
    if sink.size != len {
        return Err(S3Error::internal("the source object's data is truncated"));
    }
    if let Some(room) = &sink.room {
        room.confirm().await?;
    }
    s.store
        .put_part(project, bucket, upload_id, part, staged)
        .await
        .map_err(S3Error::internal)?;
    Ok(xml(format!(
        "<CopyPartResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><LastModified>{}</LastModified><ETag>{}</ETag></CopyPartResult>",
        iso8601(OffsetDateTime::now_utc()),
        esc(&format!("\"{}\"", hex::encode(sink.md.finalize())))
    )))
}

async fn complete_upload(
    s: &AppState,
    project: &str,
    bucket: &str,
    key: &str,
    upload_id: &str,
    headers: &HeaderMap,
    signer: Option<sigv4::ChunkSigner>,
    body: Body,
) -> S3Result {
    check_upload(s, project, bucket, key, upload_id).await?;
    let precondition = precondition(headers)?;
    let req: CompleteRequest = receive_xml(s, headers, signer, body).await?;
    let parts = req.parts.into_iter();
    let mut parts: Vec<(u32, Option<String>)> = parts
        .map(|p| (p.number, p.etag.map(|e| e.trim_matches('"').to_owned())))
        .collect();
    if parts.is_empty() {
        return Err(S3Error::bad("no parts"));
    }
    parts.sort_unstable();
    parts.dedup();
    if let Some(twice) = parts.windows(2).find(|w| w[0].0 == w[1].0) {
        return Err(S3Error::bad(format!("part {} is listed twice", twice[0].0)));
    }
    let meta = s
        .store
        .complete_upload(project, bucket, upload_id, &parts, precondition)
        .await
        .map_err(|e| S3Error::new(StatusCode::BAD_REQUEST, "InvalidPart", e.to_string()))?
        .ok_or_else(S3Error::precondition_failed)?;
    Ok(xml(format!(
        "<CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag></CompleteMultipartUploadResult>",
        esc(bucket),
        esc(key),
        esc(&meta.etag)
    )))
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`).
#[cfg(kani)]
mod verified {
    use super::*;

    /// Of every size and every range, what is read is inside the object,
    /// starts where asked, and is no more than asked for.
    #[kani::proof]
    fn ranges_are_inside() {
        let (a, b): (Option<u64>, Option<u64>) = (kani::any(), kani::any());
        let size: u64 = kani::any();
        let Some((start, end)) = range_of(a, b, size) else {
            // Refused: nothing that was asked for is there.
            assert!(match (a, b) {
                (None, None) => true,
                (None, Some(count)) => count == 0 || size == 0,
                (Some(a), b) => a >= size || b.is_some_and(|b| b < a),
            });
            return;
        };
        assert!(start <= end && end < size);
        match (a, b) {
            (Some(a), b) => assert!(start == a && b.is_none_or(|b| end <= b)),
            (None, count) => assert!(end == size - 1 && end - start < count.unwrap()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), Some((0, 9)));
        assert_eq!(parse_range("bytes=90-", 100), Some((90, 99)));
        assert_eq!(parse_range("bytes=-10", 100), Some((90, 99)));
        assert_eq!(parse_range("bytes=95-200", 100), Some((95, 99)));
        assert_eq!(parse_range("bytes=100-", 100), None);
        assert_eq!(parse_range("bytes=0-1,4-5", 100), None);
    }

    #[test]
    fn targets() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("s3.ownlab.internal"));
        let t = |h: &HeaderMap, p: &str| target(h, p).ok();
        assert_eq!(
            t(&h, "/b/a/key%20x"),
            Some((Some("b".into()), Some("a/key x".into())))
        );
        assert_eq!(t(&h, "/b"), Some((Some("b".into()), None)));
        assert_eq!(t(&h, "/b/"), Some((Some("b".into()), None)));
        assert_eq!(t(&h, "/"), Some((None, None)));
        // Slashes after the separator are part of the key.
        assert_eq!(t(&h, "/b//k"), Some((Some("b".into()), Some("/k".into()))));
        h.insert(
            header::HOST,
            HeaderValue::from_static("uploads.s3.ownlab.internal:80"),
        );
        assert_eq!(
            t(&h, "/k"),
            Some((Some("uploads".into()), Some("k".into())))
        );
        // ... in both addressing styles.
        assert_eq!(
            t(&h, "//k"),
            Some((Some("uploads".into()), Some("/k".into())))
        );
    }

    #[test]
    fn copy_sources() {
        let ok = |s: &str| copy_source(s).ok();
        let pair = |b: &str, k: &str| Some((b.to_owned(), k.to_owned()));
        assert_eq!(ok("/b/dir/k%20x"), pair("b", "dir/k x"));
        assert_eq!(ok("b/k?versionId=3"), pair("b", "k"));
        // An encoded `?` is part of the key, not the start of a query.
        assert_eq!(ok("b/what%3Fnow?versionId=3"), pair("b", "what?now"));
        assert_eq!(ok("b//k"), pair("b", "/k"));
        assert_eq!(ok("b"), None);
        assert_eq!(ok("b/"), None);
        assert_eq!(ok("b/%FF"), None);
    }

    #[test]
    fn rejects_keys_s3_rejects() {
        let h = HeaderMap::new();
        // Invalid UTF-8 must not be replaced by U+FFFD: `%FF` and `%FE`
        // would otherwise both be the key `\u{FFFD}`.
        let err = target(&h, "/b/%FF").unwrap_err();
        assert_eq!(err.code, "InvalidURI");

        let longest = format!("/b/{}", "k".repeat(MAX_KEY_LEN));
        assert!(target(&h, &longest).is_ok());
        let err = target(&h, &format!("{longest}k")).unwrap_err();
        assert_eq!(err.code, "KeyTooLongError");
    }

    #[test]
    fn admin_bucket_names() {
        assert_eq!(
            resolve_bucket(&Principal::Admin, "shop.uploads"),
            ("shop".into(), "uploads".into())
        );
        assert_eq!(
            resolve_bucket(&Principal::Admin, "logs"),
            ("default".into(), "logs".into())
        );
    }

    #[test]
    fn xml_bodies() {
        let body = "<Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Quiet>true</Quiet>\
                    <Object><Key>a&amp;b</Key></Object><Object><Key>c</Key><VersionId>1</VersionId></Object></Delete>";
        let req: DeleteRequest = parse_xml(body).unwrap();
        assert!(req.quiet);
        let keys: Vec<_> = req.objects.iter().map(|o| o.key.as_str()).collect();
        assert_eq!(keys, ["a&b", "c"]);

        let body = "<CompleteMultipartUpload><Part><ETag>\"x\"</ETag><PartNumber>2</PartNumber></Part>\
                    <Part><PartNumber>1</PartNumber></Part></CompleteMultipartUpload>";
        let req: CompleteRequest = parse_xml(body).unwrap();
        assert_eq!(
            req.parts.iter().map(|p| p.number).collect::<Vec<_>>(),
            [2, 1]
        );

        assert!(parse_xml::<DeleteRequest>("<Delete><Object>").is_err());
        assert_eq!(esc("<a&'\">"), "&lt;a&amp;&apos;&quot;&gt;");
    }

    /// One credential, `AK`, of the operator.
    #[derive(Debug)]
    struct OneKey;
    impl Backend for OneKey {
        fn credential(&self, access_key: &str) -> Option<Credential> {
            (access_key == "AK").then(|| Credential {
                secret: "secret".into(),
                session_token: None,
                principal: Principal::Admin,
            })
        }
        fn bucket_exists(&self, _: &str, _: &str) -> bool {
            true
        }
        fn buckets(&self) -> Vec<(String, String)> {
            Vec::new()
        }
    }

    /// Whoever sees a signed request must not be able to make another one
    /// of it that does something else.
    #[test]
    fn signatures_cover_what_a_request_does() {
        let dir = tempfile::tempdir().unwrap();
        let s = AppState {
            backend: Arc::new(OneKey),
            store: Store::open(dir.path()).unwrap(),
        };
        let now = OffsetDateTime::now_utc();
        let fmt = time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
        let date = now.format(&fmt).unwrap();
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("host", "uploads.s3.ownlab.internal"),
            ("x-amz-content-sha256", sigv4::UNSIGNED_PAYLOAD),
            ("x-amz-date", &date),
        ] {
            headers.insert(name, HeaderValue::from_str(value).unwrap());
        }
        let authorization = |signature: &str| {
            format!(
                "AWS4-HMAC-SHA256 Credential=AK/{}/us-east-1/s3/aws4_request,\
                 SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature={signature}",
                &date[..8]
            )
        };
        let (path, query) = ("/shop/key", "uploadId=1&uploadId=2");
        let signature = sigv4::expected_signature(
            &sigv4::parse_authorization(&authorization("")).unwrap(),
            &sigv4::RequestParts {
                method: &Method::PUT,
                path,
                query,
                headers: &headers,
            },
            "secret",
        )
        .unwrap();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&authorization(&signature)).unwrap(),
        );
        let accepted = |headers: &HeaderMap, query: &str| {
            let peer = SocketAddr::from(([10, 80, 0, 2], 1));
            authenticate(&s, peer, &Method::PUT, path, query, headers).is_ok()
        };
        assert!(accepted(&headers, query));
        assert_eq!(
            target(&headers, path).unwrap().0.as_deref(),
            Some("uploads")
        );

        // A `Host` that isn't text, before the one that was signed: the
        // bucket would be read from the path.
        let mut other = HeaderMap::new();
        other.append("host", HeaderValue::from_bytes(b"\xff").unwrap());
        for (name, value) in &headers {
            other.append(name, value.clone());
        }
        assert_eq!(target(&other, path).unwrap().0.as_deref(), Some("shop"));
        assert!(!accepted(&other, query), "another bucket");

        // A copy of an object in place of the body.
        let mut other = headers.clone();
        other.insert("x-amz-copy-source", HeaderValue::from_static("/b/k"));
        assert!(!accepted(&other, query), "a copy");

        // A value split at its comma, of which only the first part is read.
        let mut one = HeaderMap::new();
        one.insert("x-amz-copy-source", HeaderValue::from_static("/b/k,l"));
        let mut two = HeaderMap::new();
        two.append("x-amz-copy-source", HeaderValue::from_static("/b/k"));
        two.append("x-amz-copy-source", HeaderValue::from_static("l"));
        one.insert("x-amz-date", HeaderValue::from_static("20130524T000000Z"));
        two.insert("x-amz-date", HeaderValue::from_static("20130524T000000Z"));
        let sign = |headers: &HeaderMap| {
            let mut auth = sigv4::parse_authorization(&authorization("")).unwrap();
            auth.signed_headers = vec!["x-amz-copy-source".into()];
            let req = sigv4::RequestParts {
                method: &Method::PUT,
                path,
                query,
                headers,
            };
            sigv4::expected_signature(&auth, &req, "secret")
        };
        assert!(sign(&one).is_some());
        assert_eq!(sign(&two), None);

        // Parameters in another order are signed the same, so they have to
        // mean the same.
        let swapped = "uploadId=2&uploadId=1";
        assert!(accepted(&headers, swapped));
        assert_eq!(parse_query(query), parse_query(swapped));
    }

    /// The buckets `uploads` and `logs` of the project `shop`, and `uploads`
    /// of `default`. The access key `AK` is whoever is given.
    #[derive(Debug)]
    struct Buckets(Principal);
    impl Backend for Buckets {
        fn credential(&self, access_key: &str) -> Option<Credential> {
            (access_key == "AK").then(|| Credential {
                secret: "secret".into(),
                session_token: None,
                principal: self.0.clone(),
            })
        }
        fn bucket_exists(&self, project: &str, bucket: &str) -> bool {
            self.buckets()
                .contains(&(project.to_owned(), bucket.to_owned()))
        }
        fn buckets(&self) -> Vec<(String, String)> {
            [
                ("default", "uploads"),
                ("shop", "logs"),
                ("shop", "uploads"),
            ]
            .map(|(p, b)| (p.to_owned(), b.to_owned()))
            .to_vec()
        }
    }

    const BODY: &str = "<Delete><Object><Key>k</Key></Object></Delete>";

    /// The status and body of the response to a request that `AK` signs, with
    /// the body `BODY`.
    async fn send_as(
        principal: Principal,
        store: &Store,
        method: &str,
        host: &str,
        uri: &str,
        copy_source: Option<&str>,
    ) -> (StatusCode, String) {
        let s = Arc::new(AppState {
            backend: Arc::new(Buckets(principal)),
            store: store.clone(),
        });
        let fmt = time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
        let date = OffsetDateTime::now_utc().format(&fmt).unwrap();
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", host)
            .header("x-amz-content-sha256", sigv4::UNSIGNED_PAYLOAD)
            .header("x-amz-date", &date);
        let mut signed = "host;x-amz-content-sha256;x-amz-date".to_owned();
        if let Some(source) = copy_source {
            req = req.header("x-amz-copy-source", source);
            signed.push_str(";x-amz-copy-source");
        }
        let mut req = req.body(Body::from(BODY)).unwrap();
        let authorization = |signature: &str| {
            format!(
                "AWS4-HMAC-SHA256 Credential=AK/{}/us-east-1/s3/aws4_request,\
                 SignedHeaders={signed},Signature={signature}",
                &date[..8]
            )
        };
        let parts = sigv4::RequestParts {
            method: req.method(),
            path: req.uri().path(),
            query: req.uri().query().unwrap_or_default(),
            headers: req.headers(),
        };
        let auth = sigv4::parse_authorization(&authorization("")).unwrap();
        let signature = sigv4::expected_signature(&auth, &parts, "secret").unwrap();
        let value = HeaderValue::from_str(&authorization(&signature)).unwrap();
        req.headers_mut().insert(header::AUTHORIZATION, value);
        let peer = SocketAddr::from(([10, 80, 0, 2], 1));
        let response = handle(State(s), ConnectInfo(peer), req).await;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    fn etag(content: &str) -> String {
        format!("\"{}\"", hex::encode(Md5::digest(content)))
    }

    /// Give a bucket the object `k` with the bucket's name in it, and no other.
    async fn fill(store: &Store, bucket: &str) {
        let (p, b) = bucket.split_once('/').unwrap();
        for object in store.list(p, b, "", None, None, 100).await.unwrap().objects {
            store.delete(p, b, &object.key).await.unwrap();
        }
        let (staged, mut file) = store.stage().await.unwrap();
        file.write_all(bucket.as_bytes()).await.unwrap();
        file.flush().await.unwrap();
        let meta = store::ObjectMeta {
            key: "k".into(),
            size: bucket.len() as u64,
            etag: etag(bucket),
            content_type: "text/plain".into(),
            last_modified: OffsetDateTime::now_utc(),
            user_metadata: BTreeMap::new(),
            data: None,
        };
        let done = store.commit(p, b, staged, &meta, Precondition::None).await;
        assert!(done.unwrap());
    }

    /// The model is `proofs/Ownlab/Buckets.lean`.
    #[tokio::test]
    async fn requests_do_what_the_model_says() {
        type Contents = BTreeMap<String, BTreeMap<String, String>>;
        async fn contents(store: &Store) -> Contents {
            let mut all = Contents::new();
            for (p, b) in Buckets(Principal::Admin).buckets() {
                let objects = store.list(&p, &b, "", None, None, 100).await.unwrap();
                let objects = objects.objects.into_iter().map(|o| (o.key, o.etag));
                all.insert(format!("{p}/{b}"), objects.collect());
            }
            all
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for (p, b) in Buckets(Principal::Admin).buckets() {
            store.create_bucket(&p, &b).await.unwrap();
            fill(&store, &format!("{p}/{b}")).await;
        }
        let before = contents(&store).await;
        let mut lines = include_str!("../testdata/buckets.txt").lines().skip(2);
        while let Some(who) = lines.next() {
            let who: Vec<&str> = who.split(' ').skip(1).collect();
            let principal = if who == ["admin"] {
                Principal::Admin
            } else {
                let grants = who[1..].iter().map(|g| {
                    let (bucket, access) = g.split_once(':').unwrap();
                    Grant {
                        bucket: bucket.into(),
                        read: access.contains('r'),
                        write: access.contains('w'),
                    }
                });
                Principal::Workload {
                    project: who[0].into(),
                    source: None,
                    grants: grants.collect(),
                }
            };
            let request = lines.next().unwrap();
            let words: Vec<&str> = request.split(' ').collect();
            let [method, host, uri, source] = words[..] else {
                panic!("{request}")
            };
            let source = (source != "none").then_some(source);
            let (status, body) = send_as(principal, &store, method, host, uri, source).await;

            let answer = lines.next().unwrap();
            let case = format!("{who:?} {request}: {answer}, but {status} {body}");
            let words: Vec<&str> = answer.split(' ').collect();
            let mut expected = before.clone();
            // Whether what is asked for is there.
            let found = |there: bool| {
                assert_eq!(status.is_success(), there, "{case}");
                if !there {
                    assert_eq!(status, StatusCode::NOT_FOUND, "{case}");
                    assert!(method == "HEAD" || body.contains("NoSuchKey"), "{case}");
                }
                there
            };
            match words[..] {
                ["buckets", ref names @ ..] => {
                    let listed = names.iter().filter(|n| !n.is_empty());
                    let listed: Vec<_> = listed.map(|n| format!("<Name>{n}</Name>")).collect();
                    let got = body.split("<Bucket>").skip(1).collect::<Vec<_>>();
                    assert_eq!(got.len(), listed.len(), "{case}");
                    for (got, name) in got.iter().zip(&listed) {
                        assert!(got.starts_with(name), "{case}");
                    }
                }
                ["refused", code] => {
                    assert_eq!(status.as_str(), code, "{case}");
                    if code == "404" && method != "HEAD" {
                        assert!(body.contains("NoSuchBucket"), "{case}");
                    }
                }
                ["does", bucket, _, "look"] => {
                    assert_eq!(status, StatusCode::OK, "{case}");
                    let etag = esc(&etag(bucket)).into_owned();
                    assert!(method == "HEAD" || body.contains(&etag), "{case}");
                }
                ["does", bucket, key, "get"] => {
                    if found(key == "k") && method == "GET" {
                        assert_eq!(body, bucket, "{case}");
                    }
                }
                ["does", bucket, key, "put"] => {
                    found(true);
                    let objects = expected.get_mut(bucket).unwrap();
                    objects.insert(key.into(), etag(BODY));
                }
                ["does", bucket, key, "copy", src, src_key] => {
                    if found(src_key == "k") {
                        let objects = expected.get_mut(bucket).unwrap();
                        objects.insert(key.into(), etag(src));
                    }
                }
                ["does", bucket, key, "delete"] => {
                    found(true);
                    expected.get_mut(bucket).unwrap().remove(key);
                }
                ["does", bucket, _, "delete-many"] => {
                    found(true);
                    expected.get_mut(bucket).unwrap().remove("k");
                }
                ["does", _, _, "upload"] | ["does", _, _, "copy-part", _, _] => {
                    assert_ne!(status, StatusCode::FORBIDDEN, "{case}");
                    assert!(!body.contains("NoSuchBucket"), "{case}");
                }
                _ => panic!("{answer}"),
            }
            assert_eq!(contents(&store).await, expected, "{case}");
            for (bucket, objects) in &expected {
                if objects != &before[bucket] {
                    fill(&store, bucket).await;
                }
            }
        }
    }

    /// The model is `proofs/Ownlab/Storage.lean`. Stands for the digests in
    /// its vectors: `md5:<data>`, and `parts:<data>+<data>` for an upload's.
    fn model_etag(text: &str) -> String {
        let (kind, of) = text.split_once(':').unwrap();
        if kind == "md5" {
            return etag(of);
        }
        let parts: Vec<_> = of.split('+').map(Md5::digest).collect();
        let all = hex::encode(Md5::digest(parts.concat()));
        format!("\"{all}-{}\"", parts.len())
    }

    #[tokio::test]
    async fn objects_change_as_the_model_says() {
        fn headers(condition: &str) -> HeaderMap {
            let mut headers = HeaderMap::new();
            headers.insert(
                "x-amz-content-sha256",
                HeaderValue::from_static(sigv4::UNSIGNED_PAYLOAD),
            );
            if condition == "absent" {
                headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("*"));
            } else if let Some(etag) = condition.strip_prefix("matches=") {
                headers.insert(header::IF_MATCH, model_etag(etag).parse().unwrap());
            }
            headers
        }
        let unhex = |s: &str| match s {
            "-" => Vec::new(),
            s => hex::decode(s).unwrap(),
        };
        let result = |r: S3Result| match r {
            Ok(_) => "ok".to_owned(),
            Err(e) if e.status == StatusCode::PRECONDITION_FAILED => "unmet".to_owned(),
            Err(e) if e.status == StatusCode::BAD_REQUEST => "invalid".to_owned(),
            Err(e) => panic!("{e:?}"),
        };
        for case in include_str!("../testdata/storage.txt")
            .split("case ")
            .skip(1)
        {
            let dir = tempfile::tempdir().unwrap();
            let open = || AppState {
                backend: Arc::new(NoBackend),
                store: Store::open(dir.path()).unwrap(),
            };
            let mut s = open();
            s.store.create_bucket("p", "b").await.unwrap();
            // The IDs that uploads have, and their keys.
            let mut uploads = BTreeMap::<&str, (String, &str)>::new();
            for line in case.lines().skip(1) {
                let w: Vec<&str> = line.split(' ').collect();
                match w[0] {
                    "put" => {
                        let body = Body::from(unhex(w[3]));
                        let r = put_object(&s, "p", "b", w[1], &headers(w[2]), None, body).await;
                        assert_eq!(result(r), w[4], "{line} in case {case}");
                    }
                    "delete" => s.store.delete("p", "b", w[1]).await.unwrap(),
                    "reopen" => s = open(),
                    "upload" => {
                        let meta = store::UploadMeta {
                            key: w[2].into(),
                            content_type: "text/plain".into(),
                            user_metadata: BTreeMap::new(),
                        };
                        let id = s.store.create_upload("p", "b", &meta).await.unwrap();
                        uploads.insert(w[1], (id, w[2]));
                    }
                    "part" => {
                        let (id, key) = &uploads[w[1]];
                        let (n, body) = (w[2].parse().unwrap(), Body::from(unhex(w[3])));
                        let headers = headers("none");
                        let r = upload_part(&s, "p", "b", key, id, n, &headers, None, body).await;
                        assert_eq!(result(r), "ok", "{line}");
                    }
                    "abort" => {
                        let (id, _) = &uploads[w[1]];
                        s.store.abort_upload("p", "b", id).await.unwrap();
                    }
                    "complete" => {
                        let (id, key) = &uploads[w[1]];
                        let mut xml = String::from("<CompleteMultipartUpload>");
                        for part in &w[4..] {
                            let (n, e) = part.split_once('=').unwrap();
                            write!(xml, "<Part><PartNumber>{n}</PartNumber>").unwrap();
                            if e != "none" {
                                write!(xml, "<ETag>{}</ETag>", esc(&model_etag(e))).unwrap();
                            }
                            xml.push_str("</Part>");
                        }
                        xml.push_str("</CompleteMultipartUpload>");
                        let (headers, xml) = (headers(w[2]), Body::from(xml));
                        let r = complete_upload(&s, "p", "b", key, id, &headers, None, xml).await;
                        assert_eq!(result(r), w[3], "{line} in case {case}");
                    }
                    "objects" => {
                        let listed = s.store.list("p", "b", "", None, None, 100).await.unwrap();
                        let mut got = Vec::new();
                        for o in listed.objects {
                            let (meta, mut f) =
                                s.store.open_object("p", "b", &o.key).await.unwrap();
                            let mut data = Vec::new();
                            f.read_to_end(&mut data).await.unwrap();
                            assert_eq!(meta.size, data.len() as u64);
                            got.push((o.key, meta.etag, data));
                        }
                        let expected = w[1..].chunks(3);
                        let expected: Vec<_> = expected
                            .map(|o| (o[0].to_owned(), model_etag(o[1]), unhex(o[2])))
                            .collect();
                        assert_eq!(got, expected, "case {case}");
                    }
                    other => panic!("{other}"),
                }
            }
        }
    }

    #[tokio::test]
    async fn buckets_without_a_grant_are_like_none() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let workload = || Principal::Workload {
            project: "shop".into(),
            source: None,
            grants: Vec::new(),
        };
        for method in ["GET", "HEAD", "PUT", "DELETE", "POST", "PATCH"] {
            for rest in ["", "/k", "?delete"] {
                let ask = |bucket: &str| {
                    let (uri, store) = (format!("/{bucket}{rest}"), &store);
                    async move { send_as(workload(), store, method, "s3", &uri, None).await }
                };
                let (there, not) = (ask("uploads").await, ask("nothing").await);
                assert_eq!(there.0, StatusCode::FORBIDDEN, "{method} {rest}");
                assert_eq!(there.0, not.0, "{method} {rest}");
                assert_eq!(there.1.replace("uploads", "nothing"), not.1);
            }
        }
    }

    /// The model is `proofs/Ownlab/Listing.lean`.
    #[test]
    fn ranges_match_the_model() {
        for line in include_str!("../testdata/ranges.txt").lines().skip(2) {
            let words: Vec<&str> = line.splitn(3, ' ').collect();
            let got = parse_range(words[2], words[0].parse().unwrap());
            let got = got.map_or("none".to_owned(), |(a, b)| format!("{a}-{b}"));
            assert_eq!(got, words[1], "{line}");
        }
    }

    #[derive(Debug)]
    struct NoBackend;
    impl Backend for NoBackend {
        fn credential(&self, _: &str) -> Option<Credential> {
            None
        }
        fn bucket_exists(&self, _: &str, _: &str) -> bool {
            false
        }
        fn buckets(&self) -> Vec<(String, String)> {
            Vec::new()
        }
    }

    /// A client that disconnects mid-upload makes the server drop the
    /// handler's future; the partial body must not stay on disk.
    #[tokio::test]
    async fn abandoned_uploads_leave_no_staging_files() {
        let dir = tempfile::tempdir().unwrap();
        let s = AppState {
            backend: Arc::new(NoBackend),
            store: Store::open(dir.path()).unwrap(),
        };
        use futures_util::StreamExt as _;
        let stalled = futures_util::stream::iter([Ok::<_, std::io::Error>(vec![b'x'; 1000])])
            .chain(futures_util::stream::pending());
        let body = Body::from_stream(stalled);
        let headers = HeaderMap::new();
        let attempt = receive_limited(&s, &headers, None, body, 1 << 20);
        let timed_out = tokio::time::timeout(std::time::Duration::from_millis(200), attempt).await;
        assert!(timed_out.is_err(), "the body never ends");
        // Dropping the future is all a disconnect does.
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let left = std::fs::read_dir(dir.path().join(".staging"))
            .unwrap()
            .count();
        assert_eq!(left, 0, "staging files left behind");
    }

    #[tokio::test]
    async fn body_size_limit_applies_to_chunked_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let s = AppState {
            backend: Arc::new(NoBackend),
            store: Store::open(dir.path()).unwrap(),
        };
        let mut chunked = HeaderMap::new();
        chunked.insert(
            "x-amz-content-sha256",
            HeaderValue::from_static("STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
        );
        // Two 8-byte chunks: within a limit of 16, over a limit of 10.
        let body = || Body::from("8\r\naaaaaaaa\r\n8\r\nbbbbbbbb\r\n0\r\n\r\n");
        let r = receive_limited(&s, &chunked, None, body(), 16)
            .await
            .unwrap();
        assert_eq!(r.size, 16);
        let e = receive_limited(&s, &chunked, None, body(), 10)
            .await
            .unwrap_err();
        assert_eq!(e.code, "EntityTooLarge");

        let plain = HeaderMap::new();
        let e = receive_limited(&s, &plain, None, Body::from("x".repeat(11)), 10)
            .await
            .unwrap_err();
        assert_eq!(e.code, "EntityTooLarge");

        // Rejected bodies leave no staging files behind.
        let left = std::fs::read_dir(dir.path().join(".staging"))
            .unwrap()
            .count();
        assert_eq!(left, 1, "only the accepted body remains");
    }

    #[tokio::test]
    async fn malformed_chunked_bodies_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let s = AppState {
            backend: Arc::new(NoBackend),
            store: Store::open(dir.path()).unwrap(),
        };
        let headers = |decoded: Option<&'static str>| {
            let mut h = HeaderMap::new();
            h.insert(
                "x-amz-content-sha256",
                HeaderValue::from_static("STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
            );
            if let Some(d) = decoded {
                h.insert("x-amz-decoded-content-length", HeaderValue::from_static(d));
            }
            h
        };
        let receive = |h: HeaderMap, body: Vec<u8>| {
            let s = &s;
            async move { receive_limited(s, &h, None, Body::from(body), 1 << 20).await }
        };

        let ok = b"4\r\nabcd\r\n0\r\n\r\n".to_vec();
        assert_eq!(
            receive(headers(Some("4")), ok.clone()).await.unwrap().size,
            4
        );
        // The decoded length must match.
        assert!(receive(headers(Some("5")), ok).await.is_err());
        // Truncated at a chunk boundary, before the final chunk.
        assert!(
            receive(headers(None), b"4\r\nabcd\r\n".to_vec())
                .await
                .is_err()
        );
        // Truncated inside a chunk, and a chunk without its CRLF.
        assert!(receive(headers(None), b"8\r\nabcd".to_vec()).await.is_err());
        assert!(
            receive(headers(None), b"4\r\nabcdXX0\r\n\r\n".to_vec())
                .await
                .is_err()
        );
        // An endless chunk header is cut off instead of being buffered.
        let endless = vec![b'1'; 1 << 16];
        let e = receive(headers(None), endless).await.unwrap_err();
        assert!(e.message.contains("too long"), "{}", e.message);
    }

    #[tokio::test]
    async fn payload_modes_are_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let s = AppState {
            backend: Arc::new(NoBackend),
            store: Store::open(dir.path()).unwrap(),
        };
        let headers = |mode: &'static str, aws_chunked: bool| {
            let mut h = HeaderMap::new();
            h.insert("x-amz-content-sha256", HeaderValue::from_static(mode));
            if aws_chunked {
                h.insert(
                    header::CONTENT_ENCODING,
                    HeaderValue::from_static("aws-chunked"),
                );
            }
            h
        };
        let receive = |h: HeaderMap, signer, body: Vec<u8>| {
            let s = &s;
            async move { receive_limited(s, &h, signer, Body::from(body), 1 << 20).await }
        };

        // A declared hash is checked even if the client claims aws-chunked
        // (Content-Encoding isn't signed).
        let wrong = "0".repeat(64).leak();
        let e = receive(headers(wrong, true), None, b"0\r\n\r\n".to_vec())
            .await
            .unwrap_err();
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        let e = receive(headers(wrong, false), None, b"x".to_vec())
            .await
            .unwrap_err();
        assert_eq!(e.code, "XAmzContentSHA256Mismatch");

        // Unsupported modes (SigV4a), and signed chunks without a signer.
        let e = receive(
            headers("STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD", false),
            None,
            Vec::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(e.code, "InvalidArgument");
        let e = receive(
            headers("STREAMING-AWS4-HMAC-SHA256-PAYLOAD", false),
            None,
            b"0\r\n\r\n".to_vec(),
        )
        .await
        .unwrap_err();
        assert_eq!(e.code, "AccessDenied");

        // A signed body (the AWS example), intact and tampered with.
        let auth = sigv4::AuthHeader {
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            date: "20130524".into(),
            region: "us-east-1".into(),
            service: "s3".into(),
            signed_headers: Vec::new(),
            signature: "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9".into(),
        };
        let signer = || {
            Some(sigv4::ChunkSigner::new(
                &auth,
                "20130524T000000Z",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ))
        };
        let mut body = Vec::new();
        for (size, sig) in [
            (
                0x10000,
                "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
            ),
            (
                0x400,
                "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
            ),
            (
                0,
                "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
            ),
        ] {
            body.extend_from_slice(format!("{size:x};chunk-signature={sig}\r\n").as_bytes());
            body.extend(std::iter::repeat_n(b'a', size));
            body.extend_from_slice(b"\r\n");
        }
        let mode = || headers("STREAMING-AWS4-HMAC-SHA256-PAYLOAD", true);
        let r = receive(mode(), signer(), body.clone()).await.unwrap();
        assert_eq!(r.size, 66560);
        let first_data = body.iter().position(|&b| b == b'\n').unwrap() + 1;
        body[first_data] = b'b';
        let e = receive(mode(), signer(), body).await.unwrap_err();
        assert_eq!(e.code, "SignatureDoesNotMatch");
    }

    #[tokio::test]
    async fn listings_url_encode_keys_on_request() {
        let dir = tempfile::tempdir().unwrap();
        let s = AppState {
            backend: Arc::new(NoBackend),
            store: Store::open(dir.path()).unwrap(),
        };
        s.store.create_bucket("p", "b").await.unwrap();
        // A control character (not representable in XML 1.0), `+`, space.
        for key in ["a\u{1}b", "c+d e", "f/g"] {
            let r = receive_limited(&s, &HeaderMap::new(), None, Body::from("x"), 10)
                .await
                .unwrap();
            let meta = store::ObjectMeta {
                key: key.into(),
                size: r.size,
                etag: "\"x\"".into(),
                content_type: "text/plain".into(),
                last_modified: OffsetDateTime::now_utc(),
                user_metadata: BTreeMap::new(),
                data: None,
            };
            commit(&s, "p", "b", r.staged, &meta, Precondition::None)
                .await
                .unwrap();
        }
        let list = |query: &str| {
            let ctx = Ctx {
                principal: Principal::Admin,
                bucket: Some(("p".into(), "b".into())),
                key: None,
                query: parse_query(query),
                signer: None,
            };
            let s = &s;
            async move {
                let r = list_objects(s, &ctx, "p", "b").await?;
                let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
                Ok::<_, S3Error>(String::from_utf8(body.to_vec()).unwrap())
            }
        };

        let body = list("list-type=2&encoding-type=url&delimiter=%2F")
            .await
            .unwrap();
        assert!(body.contains("<EncodingType>url</EncodingType>"));
        assert!(body.contains("<Key>a%01b</Key>"), "{body}");
        assert!(body.contains("<Key>c%2Bd%20e</Key>"), "{body}");
        assert!(body.contains("<Prefix>f/</Prefix>"), "{body}");
        assert!(body.contains("<Delimiter>/</Delimiter>"), "{body}");
        assert!(list("encoding-type=base64").await.is_err());

        // v2 pagination with opaque tokens, whatever the keys contain.
        let first = list("list-type=2&max-keys=1").await.unwrap();
        let token = first
            .split("<NextContinuationToken>")
            .nth(1)
            .and_then(|t| t.split('<').next())
            .unwrap();
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()), "{token}");
        let second = list(&format!(
            "list-type=2&max-keys=1&continuation-token={token}"
        ))
        .await
        .unwrap();
        assert!(second.contains("<Key>c+d e</Key>"), "{second}");
        assert!(list("list-type=2&continuation-token=zz").await.is_err());
    }

    #[test]
    fn copy_ranges() {
        let ok = |r: &str| parse_copy_range(r, 10).ok();
        assert_eq!(ok("bytes=0-9"), Some((0, 9)));
        assert_eq!(ok("bytes=3-3"), Some((3, 3)));
        for bad in [
            "bytes=0-10",
            "bytes=10-10",
            "bytes=5-4",
            "bytes=5-",
            "bytes=-5",
            "bytes=0-1,3-4",
            "bytes=+0-1",
            "bytes=0-99999999999999999999",
            "0-1",
            "",
        ] {
            assert_eq!(ok(bad), None, "{bad}");
        }
        assert!(parse_copy_range("bytes=0-0", 0).is_err());
    }

    /// A workload in project `p`: it can read and write `dst`, read `src`,
    /// and only write `private`. Every bucket exists except `missing`.
    #[derive(Debug)]
    struct Workload;
    impl Backend for Workload {
        fn credential(&self, _: &str) -> Option<Credential> {
            let grant = |bucket: &str, read, write| Grant {
                bucket: bucket.into(),
                read,
                write,
            };
            Some(Credential {
                secret: "secret".into(),
                session_token: None,
                principal: Principal::Workload {
                    project: "p".into(),
                    source: None,
                    grants: vec![
                        grant("dst", true, true),
                        grant("src", true, false),
                        grant("missing", true, false),
                        grant("private", false, true),
                    ],
                },
            })
        }
        fn bucket_exists(&self, _: &str, bucket: &str) -> bool {
            bucket != "missing"
        }
        fn buckets(&self) -> Vec<(String, String)> {
            Vec::new()
        }
    }

    /// Send a signed request through the whole server. Returns the status,
    /// the `ETag` header, and the body.
    async fn send(
        s: &Shared,
        method: Method,
        uri: &str,
        extra: &[(&'static str, &str)],
        body: &str,
    ) -> (StatusCode, Option<String>, String) {
        let now = OffsetDateTime::now_utc();
        let format =
            time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
        let amz_date = now.format(&format).unwrap();
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "s3.ownlab.internal")
            .header("x-amz-date", &amz_date)
            .header(
                "x-amz-content-sha256",
                hex::encode(Sha256::digest(body.as_bytes())),
            );
        for (name, value) in extra {
            // Raw bytes: a client can send values that aren't ASCII.
            req = req.header(*name, HeaderValue::from_bytes(value.as_bytes()).unwrap());
        }
        let mut req = req.body(Body::from(body.to_owned())).unwrap();
        let mut signed_headers: Vec<String> =
            req.headers().keys().map(ToString::to_string).collect();
        signed_headers.sort();
        let mut auth = sigv4::AuthHeader {
            access_key: "AK".into(),
            date: amz_date[..8].into(),
            region: REGION.into(),
            service: "s3".into(),
            signed_headers,
            signature: String::new(),
        };
        let parts = sigv4::RequestParts {
            method: req.method(),
            path: req.uri().path(),
            query: req.uri().query().unwrap_or_default(),
            headers: req.headers(),
        };
        // There is none for headers that aren't text.
        auth.signature = sigv4::expected_signature(&auth, &parts, "secret").unwrap_or_default();
        let value = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}/{}/{}/aws4_request, SignedHeaders={}, Signature={}",
            auth.access_key,
            auth.date,
            auth.region,
            auth.service,
            auth.signed_headers.join(";"),
            auth.signature
        );
        req.headers_mut()
            .insert(header::AUTHORIZATION, value.parse().unwrap());

        let peer = SocketAddr::from(([127, 0, 0, 1], 1));
        let r = handle(State(Arc::clone(s)), ConnectInfo(peer), req).await;
        let status = r.status();
        let etag = r
            .headers()
            .get(header::ETAG)
            .map(|v| v.to_str().unwrap().to_owned());
        let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        (status, etag, String::from_utf8(body.to_vec()).unwrap())
    }

    /// The text of the first `<name>` element.
    fn element<'a>(xml: &'a str, name: &str) -> &'a str {
        xml.split_once(&format!("<{name}>"))
            .and_then(|(_, rest)| rest.split_once(&format!("</{name}>")))
            .unwrap_or_else(|| panic!("no {name} in {xml}"))
            .0
    }

    /// A server whose `src` and `private` buckets hold `0123456789` as
    /// `dir/k x`, and the ID of an upload to `dst/big`.
    async fn copy_fixture(dir: &tempfile::TempDir) -> (Shared, String) {
        let s: Shared = Arc::new(AppState {
            backend: Arc::new(Workload),
            store: Store::open(dir.path()).unwrap(),
        });
        for bucket in ["src", "dst", "private"] {
            s.store.create_bucket("p", bucket).await.unwrap();
        }
        for bucket in ["src", "private"] {
            put_object(
                &s,
                "p",
                bucket,
                "dir/k x",
                &HeaderMap::new(),
                None,
                Body::from("0123456789"),
            )
            .await
            .unwrap();
        }
        let (status, _, body) = send(&s, Method::POST, "/dst/big?uploads=", &[], "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let id = element(&body, "UploadId").to_owned();
        (s, id)
    }

    #[tokio::test]
    async fn parts_are_copied_from_objects() {
        let dir = tempfile::tempdir().unwrap();
        let (s, id) = copy_fixture(&dir).await;
        let part = |n: u32| format!("/dst/big?partNumber={n}&uploadId={id}");
        let quoted_md5 = |data: &str| format!("&quot;{}&quot;", hex::encode(Md5::digest(data)));

        // The whole object.
        let source = ("x-amz-copy-source", "/src/dir/k%20x");
        let (status, _, body) = send(&s, Method::PUT, &part(1), &[source], "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("<CopyPartResult"), "{body}");
        assert_eq!(element(&body, "ETag"), quoted_md5("0123456789"));
        assert!(element(&body, "LastModified").ends_with('Z'), "{body}");

        // A range of it.
        let range = ("x-amz-copy-source-range", "bytes=2-5");
        let (status, _, body) = send(&s, Method::PUT, &part(2), &[source, range], "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(element(&body, "ETag"), quoted_md5("2345"));

        // Alongside a part that is uploaded.
        let (status, etag, _) = send(&s, Method::PUT, &part(3), &[], "end").await;
        assert_eq!(status, StatusCode::OK);
        assert!(etag.is_some());

        let complete = "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber></Part>\
                        <Part><PartNumber>2</PartNumber></Part>\
                        <Part><PartNumber>3</PartNumber></Part></CompleteMultipartUpload>";
        let uri = format!("/dst/big?uploadId={id}");
        let (status, _, body) = send(&s, Method::POST, &uri, &[], complete).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = send(&s, Method::GET, "/dst/big", &[], "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "01234567892345end");
    }

    #[tokio::test]
    async fn refused_part_copies_store_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (s, id) = copy_fixture(&dir).await;
        let part = format!("/dst/big?partNumber=1&uploadId={id}");
        let other_key = format!("/dst/other?partNumber=1&uploadId={id}");
        let bad_part = format!("/dst/big?partNumber=0&uploadId={id}");
        let good = "/src/dir/k%20x";

        for (uri, source, range, status, code) in [
            // `private` can be written, but not read.
            (&part, "/private/dir/k%20x", None, 403, "AccessDenied"),
            (&part, "/ungranted/k", None, 403, "AccessDenied"),
            (&part, "/missing/k", None, 404, "NoSuchBucket"),
            (&part, "/src/nope", None, 404, "NoSuchKey"),
            (&part, "src", None, 400, "InvalidRequest"),
            // Not text, so its signature can't cover it.
            (&part, "/src/caf\u{e9}", None, 403, "AccessDenied"),
            (&part, good, Some("bytes=5-10"), 400, "InvalidArgument"),
            (&part, good, Some("bytes=10-12"), 400, "InvalidArgument"),
            (&part, good, Some("bytes=5-"), 400, "InvalidArgument"),
            (&part, good, Some("nonsense"), 400, "InvalidArgument"),
            (&other_key, good, None, 404, "NoSuchUpload"),
            (&bad_part, good, None, 400, "InvalidRequest"),
        ] {
            let mut headers = vec![("x-amz-copy-source", source)];
            headers.extend(range.map(|r| ("x-amz-copy-source-range", r)));
            let (got, _, body) = send(&s, Method::PUT, uri, &headers, "").await;
            assert_eq!(got.as_u16(), status, "{source} {range:?}: {body}");
            assert_eq!(element(&body, "Code"), code, "{source} {range:?}");
        }

        let upload = dir.path().join("p/dst/uploads").join(&id);
        let files: Vec<_> = std::fs::read_dir(upload)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(files, ["meta.json"], "a refused copy stored a part");
    }

    /// `CopyObject` resolves and authorizes its source the same way.
    #[tokio::test]
    async fn objects_are_copied() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _) = copy_fixture(&dir).await;
        let copy = async |source: &str| {
            let headers = [("x-amz-copy-source", source)];
            send(&s, Method::PUT, "/dst/copy", &headers, "").await
        };
        let (status, _, body) = copy("/private/dir/k%20x").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, _, body) = copy("/src/caf\u{e9}").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(s.store.head("p", "dst", "copy").await.is_none());

        let (status, _, body) = copy("/src/dir/k%20x").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, _, body) = send(&s, Method::GET, "/dst/copy", &[], "").await;
        assert_eq!(body, "0123456789");
    }

    #[test]
    fn http_dates() {
        let t = OffsetDateTime::from_unix_timestamp(1_369_353_600).unwrap();
        assert_eq!(http_date(t), "Fri, 24 May 2013 00:00:00 GMT");
    }

    /// Buckets `a` and `b` of a project that may store 100 bytes, 60 of them
    /// in `a`.
    #[derive(Debug)]
    struct Limited;
    impl Backend for Limited {
        fn credential(&self, _: &str) -> Option<Credential> {
            Some(Credential {
                secret: "secret".into(),
                session_token: None,
                principal: Principal::Workload {
                    project: "p".into(),
                    source: None,
                    grants: ["a", "b"]
                        .map(|bucket| Grant {
                            bucket: bucket.into(),
                            read: true,
                            write: true,
                        })
                        .into(),
                },
            })
        }
        fn bucket_exists(&self, _: &str, _: &str) -> bool {
            true
        }
        fn buckets(&self) -> Vec<(String, String)> {
            Vec::new()
        }
        fn quota(&self, _: &str, bucket: &str) -> Quota {
            Quota {
                bucket: (bucket == "a").then_some(60),
                project: Some(100),
            }
        }
    }

    #[tokio::test]
    async fn quotas_hold() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for bucket in ["a", "b"] {
            store.create_bucket("p", bucket).await.unwrap();
        }
        let s: Shared = Arc::new(AppState {
            backend: Arc::new(Limited),
            store: store.clone(),
        });
        let put = async |uri: &str, n: usize| {
            let (status, _, body) = send(&s, Method::PUT, uri, &[], &"x".repeat(n)).await;
            if status != StatusCode::OK {
                assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
                assert_eq!(element(&body, "Code"), "QuotaExceeded");
            }
            status == StatusCode::OK
        };
        assert!(!put("/a/big", 61).await, "the bucket's quota");
        assert!(put("/a/k", 60).await);
        assert!(!put("/a/k2", 1).await);
        assert!(!put("/b/big", 41).await, "the project's quota");
        assert!(put("/b/k", 10).await);
        // Copies count, too.
        let copy = [("x-amz-copy-source", "/a/k")];
        let (status, ..) = send(&s, Method::PUT, "/b/copy", &copy, "").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // So do parts of an upload that isn't finished.
        let (_, _, body) = send(&s, Method::POST, "/b/parts?uploads", &[], "").await;
        let upload = format!(
            "/b/parts?partNumber=1&uploadId={}",
            element(&body, "UploadId")
        );
        assert!(put(&upload, 20).await);
        assert_eq!(store.project_size("p").await.unwrap() / 10, 9);
        assert!(!put("/b/k2", 11).await);

        // And what is in the trash, until it is purged.
        store.trash_bucket("p", "a", "t1").await.unwrap();
        assert!(!put("/b/k2", 11).await);
        store.purge_bucket("p", "t1").await.unwrap();
        assert!(put("/b/k2", 11).await);
        // Nothing is left of those that were refused.
        assert_eq!(store.being_received("p", "b"), (0, 0));
    }

    /// Uploads at the same time can't take the same room.
    #[tokio::test]
    async fn quotas_hold_for_uploads_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let s = AppState {
            backend: Arc::new(Limited),
            store: Store::open(dir.path()).unwrap(),
        };
        let mut first = Room::new(&s, "p", "b").await.unwrap();
        let mut second = Room::new(&s, "p", "b").await.unwrap();
        first.take(60).unwrap();
        assert!(second.take(60).is_err());
        drop(second);
        first.confirm().await.unwrap();
        let mut third = Room::new(&s, "p", "a").await.unwrap();
        third.take(40).unwrap();
        // The first is stored: it counts as that from now on.
        s.store.create_bucket("p", "b").await.unwrap();
        let path = dir.path().join("p/b/uploads/u");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("part-1"), [0; 61]).unwrap();
        drop(first);
        assert!(third.confirm().await.is_err());
    }
}
