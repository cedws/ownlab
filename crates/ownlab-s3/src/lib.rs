//! S3-compatible object storage.
//!
//! Supports the subset of S3 that SDKs and common tools use: `ListBuckets`,
//! `HeadBucket`, `ListObjects(V2)`, `GetObject` (with ranges), `HeadObject`,
//! `PutObject`, `CopyObject`, `DeleteObject(s)`, and multipart uploads.
//! Requests must be signed with `SigV4` (header auth); `aws-chunked` bodies
//! are decoded (chunk signatures are not verified; the seed signature
//! covers the headers).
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
use percent_encoding::percent_decode_str;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio_util::io::{ReaderStream, StreamReader};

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
    fn bad(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "InvalidRequest", msg)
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
}

fn parse_query(raw: &str) -> BTreeMap<String, String> {
    raw.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            let dec = |s: &str| percent_decode_str(s).decode_utf8_lossy().into_owned();
            (dec(k), dec(v))
        })
        .collect()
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
) -> Result<Principal, S3Error> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(sigv4::parse_authorization)
        .ok_or_else(|| S3Error::denied("requests must be signed with AWS Signature Version 4"))?;
    if let Some(h) = sigv4::missing_signed_header(&auth) {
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
    let expected = sigv4::expected_signature(&auth, &req, &cred.secret)
        .ok_or_else(|| S3Error::denied("missing x-amz-date"))?;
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
    Ok(cred.principal)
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

    let principal = authenticate(s, peer, &method, &path, &raw_query, &headers)?;
    let (bucket_name, key) = target(&headers, &path)?;
    let bucket = bucket_name
        .as_deref()
        .map(|b| resolve_bucket(&principal, b));
    let ctx = Ctx {
        principal,
        bucket,
        key,
        query: parse_query(&raw_query),
    };

    let Some((project, bucket)) = ctx.bucket.clone() else {
        return if method == Method::GET {
            Ok(list_buckets(s, &ctx))
        } else {
            Err(S3Error::bad("missing bucket"))
        };
    };
    if !s.backend.bucket_exists(&project, &bucket) {
        // Don't reveal which buckets exist to workloads without a grant.
        authorize(&ctx, false)?;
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
            delete_objects(s, &project, &bucket, body).await
        }
        (&Method::GET | &Method::HEAD, Some(key)) => {
            authorize(&ctx, false)?;
            get_object(s, &project, &bucket, &key, &headers, method == Method::HEAD).await
        }
        (&Method::PUT, Some(key)) => {
            authorize(&ctx, true)?;
            if let (Some(n), Some(id)) = (ctx.query.get("partNumber"), ctx.query.get("uploadId")) {
                let n: u32 = n.parse().map_err(|_| S3Error::bad("bad partNumber"))?;
                return upload_part(s, &project, &bucket, &key, id, n, &headers, body).await;
            }
            if let Some(src) = headers
                .get("x-amz-copy-source")
                .and_then(|v| v.to_str().ok())
            {
                return copy_object(s, &ctx, &project, &bucket, &key, src).await;
            }
            put_object(s, &project, &bucket, &key, &headers, body).await
        }
        (&Method::DELETE, Some(key)) => {
            authorize(&ctx, true)?;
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
                complete_upload(s, &project, &bucket, &key, id, body).await
            } else {
                Err(S3Error::bad("unsupported POST"))
            }
        }
        _ => Err(S3Error::new(
            StatusCode::NOT_IMPLEMENTED,
            "NotImplemented",
            "operation not supported",
        )),
    }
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

async fn list_objects(s: &AppState, ctx: &Ctx, project: &str, bucket: &str) -> S3Result {
    let q = &ctx.query;
    let v2 = q.get("list-type").is_some_and(|v| v == "2");
    let prefix = q.get("prefix").cloned().unwrap_or_default();
    let delimiter = q.get("delimiter").cloned();
    let max_keys: usize = q
        .get("max-keys")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000)
        .min(1000);
    let after = if v2 {
        q.get("continuation-token")
            .or_else(|| q.get("start-after"))
            .cloned()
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
        esc(&prefix)
    ));
    if let Some(d) = &delimiter {
        out.push_str(&format!("<Delimiter>{}</Delimiter>", esc(d)));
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
        if let Some(next) = &listing.next_marker {
            out.push_str(&format!(
                "<NextContinuationToken>{}</NextContinuationToken>",
                esc(next)
            ));
        }
    } else {
        out.push_str(&format!(
            "<Marker>{}</Marker>",
            esc(after.as_deref().unwrap_or_default())
        ));
        if let Some(next) = &listing.next_marker {
            out.push_str(&format!("<NextMarker>{}</NextMarker>", esc(next)));
        }
    }
    for o in &listing.objects {
        out.push_str(&format!(
            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
            esc(&o.key),
            iso8601(o.last_modified),
            esc(&o.etag),
            o.size
        ));
    }
    for p in &listing.common_prefixes {
        out.push_str(&format!(
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            esc(p)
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
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().ok()?;
        (size.saturating_sub(n), size.checked_sub(1)?)
    } else {
        let start: u64 = a.parse().ok()?;
        let end = if b.is_empty() {
            size.checked_sub(1)?
        } else {
            b.parse::<u64>().ok()?.min(size.checked_sub(1)?)
        };
        (start, end)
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

/// A received request body on disk.
#[derive(Debug)]
struct Received {
    staged: store::Staged,
    size: u64,
    sha256: String,
    md5: String,
}

/// Stream the body to a staging file, decoding `aws-chunked` if needed, and
/// verify the declared payload hash.
async fn receive(s: &AppState, headers: &HeaderMap, body: Body) -> Result<Received, S3Error> {
    receive_limited(s, headers, body, MAX_OBJECT).await
}

async fn receive_limited(
    s: &AppState,
    headers: &HeaderMap,
    body: Body,
    limit: u64,
) -> Result<Received, S3Error> {
    let declared = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(sigv4::UNSIGNED_PAYLOAD)
        .to_owned();
    let chunked = declared.starts_with("STREAMING-")
        || headers
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("aws-chunked"));

    let (staged, mut file) = s.store.stage().await.map_err(S3Error::internal)?;
    let reader = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other));
    let mut reader = BufReader::new(reader);
    let mut sha = Sha256::new();
    let mut md = Md5::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; 64 * 1024];

    let result: std::io::Result<()> = async {
        if chunked {
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await? == 0 {
                    break;
                }
                let hex_len = line.trim_end().split(';').next().unwrap_or("0");
                let mut remaining = u64::from_str_radix(hex_len.trim(), 16).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk header")
                })?;
                if remaining == 0 {
                    break; // trailers (checksums) follow; ignored
                }
                while remaining > 0 {
                    let want =
                        usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                    let n = reader.read(&mut buf[..want]).await?;
                    if n == 0 {
                        return Err(std::io::ErrorKind::UnexpectedEof.into());
                    }
                    sha.update(&buf[..n]);
                    md.update(&buf[..n]);
                    file.write_all(&buf[..n]).await?;
                    remaining -= n as u64;
                    size += n as u64;
                    if size > limit {
                        return Err(too_large());
                    }
                }
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await?;
            }
        } else {
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                sha.update(&buf[..n]);
                md.update(&buf[..n]);
                file.write_all(&buf[..n]).await?;
                size += n as u64;
                if size > limit {
                    return Err(too_large());
                }
            }
        }
        file.flush().await?;
        Ok(())
    }
    .await;

    if let Err(e) = result {
        s.store.discard(staged).await;
        if e.kind() == std::io::ErrorKind::FileTooLarge {
            return Err(S3Error::new(
                StatusCode::BAD_REQUEST,
                "EntityTooLarge",
                format!("objects and parts are limited to {limit} bytes"),
            ));
        }
        return Err(S3Error::bad(format!("reading body: {e}")));
    }
    let sha256 = hex::encode(sha.finalize());
    if !chunked && declared != sigv4::UNSIGNED_PAYLOAD && !declared.eq_ignore_ascii_case(&sha256) {
        s.store.discard(staged).await;
        return Err(S3Error::new(
            StatusCode::BAD_REQUEST,
            "XAmzContentSHA256Mismatch",
            "payload hash mismatch",
        ));
    }
    Ok(Received {
        staged,
        size,
        sha256,
        md5: hex::encode(md.finalize()),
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

async fn put_object(
    s: &AppState,
    project: &str,
    bucket: &str,
    key: &str,
    headers: &HeaderMap,
    body: Body,
) -> S3Result {
    let r = receive(s, headers, body).await?;
    let meta = store::ObjectMeta {
        key: key.to_owned(),
        size: r.size,
        etag: format!("\"{}\"", r.md5),
        content_type: content_type(headers),
        last_modified: OffsetDateTime::now_utc(),
        user_metadata: user_metadata(headers),
        data: None,
    };
    s.store
        .commit(project, bucket, r.staged, &meta)
        .await
        .map_err(S3Error::internal)?;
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

async fn copy_object(
    s: &AppState,
    ctx: &Ctx,
    project: &str,
    bucket: &str,
    key: &str,
    source: &str,
) -> S3Result {
    let (src_bucket, src_key) = copy_source(source)?;
    let src_key = src_key.as_str();
    let (src_project, src_bucket) = resolve_bucket(&ctx.principal, &src_bucket);
    let src_ctx = Ctx {
        principal: ctx.principal.clone(),
        bucket: Some((src_project.clone(), src_bucket.clone())),
        key: None,
        query: BTreeMap::new(),
    };
    authorize(&src_ctx, false)?;
    if !s.backend.bucket_exists(&src_project, &src_bucket) {
        return Err(S3Error::no_bucket());
    }
    let meta = s
        .store
        .head(&src_project, &src_bucket, src_key)
        .await
        .ok_or_else(S3Error::no_key)?;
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
    s.store
        .commit(project, bucket, staged, &new_meta)
        .await
        .map_err(S3Error::internal)?;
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

async fn read_small_body(body: Body) -> Result<String, S3Error> {
    let bytes = axum::body::to_bytes(body, 16 << 20)
        .await
        .map_err(|e| S3Error::bad(e.to_string()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

async fn delete_objects(s: &AppState, project: &str, bucket: &str, body: Body) -> S3Result {
    let req: DeleteRequest = parse_xml(&read_small_body(body).await?)?;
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

async fn upload_part(
    s: &AppState,
    project: &str,
    bucket: &str,
    key: &str,
    upload_id: &str,
    part: u32,
    headers: &HeaderMap,
    body: Body,
) -> S3Result {
    if !(1..=10_000).contains(&part) {
        return Err(S3Error::bad("partNumber must be 1..10000"));
    }
    check_upload(s, project, bucket, key, upload_id).await?;
    let r = receive(s, headers, body).await?;
    s.store
        .put_part(project, bucket, upload_id, part, r.staged)
        .await
        .map_err(S3Error::internal)?;
    Ok(([(header::ETAG, format!("\"{}\"", r.md5))], StatusCode::OK).into_response())
}

async fn complete_upload(
    s: &AppState,
    project: &str,
    bucket: &str,
    key: &str,
    upload_id: &str,
    body: Body,
) -> S3Result {
    check_upload(s, project, bucket, key, upload_id).await?;
    let req: CompleteRequest = parse_xml(&read_small_body(body).await?)?;
    let mut parts: Vec<u32> = req.parts.into_iter().map(|p| p.number).collect();
    if parts.is_empty() {
        return Err(S3Error::bad("no parts"));
    }
    parts.sort_unstable();
    parts.dedup();
    let meta = s
        .store
        .complete_upload(project, bucket, upload_id, &parts)
        .await
        .map_err(|e| S3Error::new(StatusCode::BAD_REQUEST, "InvalidPart", e.to_string()))?;
    Ok(xml(format!(
        "<CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag></CompleteMultipartUploadResult>",
        esc(bucket),
        esc(key),
        esc(&meta.etag)
    )))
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
        let r = receive_limited(&s, &chunked, body(), 16).await.unwrap();
        assert_eq!(r.size, 16);
        let e = receive_limited(&s, &chunked, body(), 10).await.unwrap_err();
        assert_eq!(e.code, "EntityTooLarge");

        let plain = HeaderMap::new();
        let e = receive_limited(&s, &plain, Body::from("x".repeat(11)), 10)
            .await
            .unwrap_err();
        assert_eq!(e.code, "EntityTooLarge");

        // Rejected bodies leave no staging files behind.
        let left = std::fs::read_dir(dir.path().join(".staging"))
            .unwrap()
            .count();
        assert_eq!(left, 1, "only the accepted body remains");
    }

    #[test]
    fn http_dates() {
        let t = OffsetDateTime::from_unix_timestamp(1_369_353_600).unwrap();
        assert_eq!(http_date(t), "Fri, 24 May 2013 00:00:00 GMT");
    }
}
