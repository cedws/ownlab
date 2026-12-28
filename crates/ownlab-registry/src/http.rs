//! The OCI distribution API (`/v2/...`) over a [`Registry`].
//!
//! Clients authenticate with HTTP Basic: the password is a registry token
//! (the user name is ignored). `docker login`, `podman login`, `crane`,
//! `skopeo`, and CI login actions all speak it. Repository names contain
//! `/`, so paths are parsed here rather than by the router.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use futures_util::TryStreamExt as _;
use percent_encoding::percent_decode_str;
use serde_json::json;
use tokio_util::io::{ReaderStream, StreamReader};

use crate::{Digest, Error, Reference, Registry, valid_repository};

/// Largest manifest accepted (the distribution spec's recommendation).
const MAX_MANIFEST: usize = 4 * 1024 * 1024;

/// What a client may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Who it is, for logs (a token name, or `anonymous`).
    pub name: String,
    pub push: bool,
    /// Repositories covered: exact names, `prefix/*` for everything under a
    /// prefix, or `*`. Empty means every repository.
    pub repositories: Vec<String>,
}

impl Grant {
    pub fn covers(&self, repo: &str) -> bool {
        self.repositories.is_empty()
            || self.repositories.iter().any(|p| {
                p == "*"
                    || p == repo
                    || p.strip_suffix("/*").is_some_and(|prefix| {
                        repo.strip_prefix(prefix)
                            .is_some_and(|r| r.starts_with('/'))
                    })
            })
    }
}

/// Decides who a client is.
pub trait Auth: Send + Sync + 'static {
    /// The grant of Basic credentials, if they are valid.
    fn authenticate(&self, user: &str, password: &str) -> Option<Grant>;
    /// What clients without credentials may do, if anything.
    fn anonymous(&self) -> Option<Grant>;
}

struct Ctx {
    registry: Arc<Registry>,
    auth: Arc<dyn Auth>,
}

pub fn router(registry: Arc<Registry>, auth: Arc<dyn Auth>) -> Router {
    Router::new()
        .fallback(handle)
        .with_state(Arc::new(Ctx { registry, auth }))
}

/// A response error in the spec's JSON form.
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "authentication required",
        )
    }

    fn denied() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "DENIED",
            "requested access to the resource is denied",
        )
    }

    fn name_invalid(repo: &str) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "NAME_INVALID",
            format!("invalid repository name `{repo}`"),
        )
    }

    fn unsupported(what: &str) -> Self {
        Self::new(StatusCode::METHOD_NOT_ALLOWED, "UNSUPPORTED", what)
    }
}

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        let (status, code) = match &e {
            Error::BlobUnknown => (StatusCode::NOT_FOUND, "BLOB_UNKNOWN"),
            Error::BlobUploadUnknown => (StatusCode::NOT_FOUND, "BLOB_UPLOAD_UNKNOWN"),
            Error::BlobUploadInvalid(_) => (StatusCode::BAD_REQUEST, "BLOB_UPLOAD_INVALID"),
            Error::RangeInvalid(_) => (StatusCode::RANGE_NOT_SATISFIABLE, "BLOB_UPLOAD_INVALID"),
            Error::DigestInvalid => (StatusCode::BAD_REQUEST, "DIGEST_INVALID"),
            Error::ManifestUnknown => (StatusCode::NOT_FOUND, "MANIFEST_UNKNOWN"),
            Error::ManifestInvalid(_) => (StatusCode::BAD_REQUEST, "MANIFEST_INVALID"),
            Error::ManifestBlobUnknown(_) => (StatusCode::BAD_REQUEST, "MANIFEST_BLOB_UNKNOWN"),
            Error::NameUnknown => (StatusCode::NOT_FOUND, "NAME_UNKNOWN"),
            Error::StorageFull(_) => (StatusCode::INSUFFICIENT_STORAGE, "DENIED"),
            Error::Internal(e) => {
                tracing::warn!("registry: {e:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN")
            }
        };
        Self::new(status, code, e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({ "errors": [{ "code": self.code, "message": self.message }] });
        let mut resp = (self.status, axum::Json(body)).into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"ownlab\""),
            );
        }
        resp
    }
}

type R = Result<Response, ApiError>;

/// Who is asking: `Err(unauthorized)` for bad credentials, `Ok(None)` for
/// no credentials and no anonymous access.
fn grant(ctx: &Ctx, headers: &HeaderMap) -> Result<Option<Grant>, ApiError> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(ctx.auth.anonymous());
    };
    let creds = value
        .to_str()
        .ok()
        .and_then(|v| {
            let (scheme, b64) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("basic").then_some(b64.trim())
        })
        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
        .and_then(|raw| String::from_utf8(raw).ok());
    let Some(creds) = creds else {
        return Err(ApiError::unauthorized());
    };
    let (user, password) = creds.split_once(':').unwrap_or((&creds, ""));
    match ctx.auth.authenticate(user, password) {
        Some(g) => Ok(Some(g)),
        None => Err(ApiError::unauthorized()),
    }
}

/// Require `push` (or pull) access to `repo`.
fn require(grant: Option<&Grant>, repo: &str, push: bool) -> Result<(), ApiError> {
    let Some(g) = grant else {
        return Err(ApiError::unauthorized());
    };
    if g.covers(repo) && (g.push || !push) {
        Ok(())
    } else {
        Err(ApiError::denied())
    }
}

/// A request path under `/v2/`.
#[derive(Debug, PartialEq, Eq)]
enum Route<'a> {
    Base,
    Catalog,
    Tags(&'a str),
    Manifest(&'a str, &'a str),
    Blob(&'a str, &'a str),
    Uploads(&'a str),
    Upload(&'a str, &'a str),
}

fn route(path: &str) -> Option<Route<'_>> {
    let rest = path.strip_prefix("/v2")?;
    if rest.is_empty() || rest == "/" {
        return Some(Route::Base);
    }
    let rest = rest.strip_prefix('/')?;
    if rest == "_catalog" {
        return Some(Route::Catalog);
    }
    // Repository components may be `manifests` or `blobs` themselves, so
    // this goes by the end of the path.
    let (head, last) = rest.rsplit_once('/')?;
    if let Some(repo) = head.strip_suffix("/tags")
        && last == "list"
    {
        Some(Route::Tags(repo))
    } else if let Some(repo) = head.strip_suffix("/manifests") {
        Some(Route::Manifest(repo, last))
    } else if let Some(repo) = head.strip_suffix("/blobs") {
        // A digest.
        if last.contains(':') {
            return Some(Route::Blob(repo, last));
        }
        (last == "uploads").then_some(Route::Uploads(repo))
    } else {
        let repo = head.strip_suffix("/blobs/uploads")?;
        Some(match last {
            "" => Route::Uploads(repo),
            id => Route::Upload(repo, id),
        })
    }
}

fn query(uri: &Uri, key: &str) -> Option<String> {
    let q = uri.query()?;
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == key).then(|| percent_decode_str(v).decode_utf8_lossy().into_owned())
    })
}

fn body_reader(body: Body) -> impl tokio::io::AsyncRead + Unpin {
    StreamReader::new(body.into_data_stream().map_err(std::io::Error::other))
}

fn digest_param(uri: &Uri) -> Result<Option<Digest>, ApiError> {
    query(uri, "digest")
        .map(|d| {
            d.parse()
                .map_err(|e: String| ApiError::new(StatusCode::BAD_REQUEST, "DIGEST_INVALID", e))
        })
        .transpose()
}

/// `Content-Range: <start>-<end>` of a chunk (some clients send `bytes `).
fn content_range_start(headers: &HeaderMap) -> Result<Option<u64>, ApiError> {
    let Some(v) = headers.get(header::CONTENT_RANGE) else {
        return Ok(None);
    };
    v.to_str()
        .ok()
        .map(|v| v.trim_start_matches("bytes ").trim_start_matches("bytes="))
        .and_then(|v| v.split_once('-'))
        .and_then(|(start, _)| start.parse().ok())
        .map(Some)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "BLOB_UPLOAD_INVALID",
                "malformed Content-Range",
            )
        })
}

fn upload_response(status: StatusCode, repo: &str, id: &str, size: u64) -> Response {
    let mut resp = status.into_response();
    let h = resp.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: String| {
        if let Ok(v) = HeaderValue::from_str(&v) {
            h.insert(k, v);
        }
    };
    set(h, "location", format!("/v2/{repo}/blobs/uploads/{id}"));
    // An empty upload has no range; `0-0` is what clients expect then.
    set(h, "range", format!("0-{}", size.saturating_sub(1)));
    set(h, "docker-upload-uuid", id.to_owned());
    h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    resp
}

fn created(location: &str, digest: &Digest) -> Response {
    let mut resp = StatusCode::CREATED.into_response();
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(location) {
        h.insert(header::LOCATION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&digest.to_string()) {
        h.insert("docker-content-digest", v);
    }
    h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    resp
}

async fn handle(State(ctx): State<Arc<Ctx>>, req: Request) -> Response {
    let mut resp = match dispatch(&ctx, req).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    };
    resp.headers_mut().insert(
        "docker-distribution-api-version",
        HeaderValue::from_static("registry/2.0"),
    );
    resp
}

async fn dispatch(ctx: &Ctx, req: Request) -> R {
    let (parts, body) = req.into_parts();
    let (uri, headers, method) = (&parts.uri, &parts.headers, parts.method.clone());
    let Some(route) = route(uri.path()) else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "not found",
        ));
    };
    let grant = grant(ctx, headers)?;
    let grant = grant.as_ref();
    let repo = match &route {
        Route::Base | Route::Catalog => None,
        Route::Tags(r)
        | Route::Manifest(r, _)
        | Route::Blob(r, _)
        | Route::Uploads(r)
        | Route::Upload(r, _) => Some(*r),
    };
    if let Some(repo) = repo
        && !valid_repository(repo)
    {
        return Err(ApiError::name_invalid(repo));
    }
    let reg = &ctx.registry;

    match (route, method) {
        (Route::Base, Method::GET | Method::HEAD) => {
            if grant.is_none() {
                return Err(ApiError::unauthorized());
            }
            Ok(axum::Json(json!({})).into_response())
        }
        (Route::Catalog, Method::GET) => {
            let Some(g) = grant else {
                return Err(ApiError::unauthorized());
            };
            let repos: Vec<String> = reg
                .repositories()
                .await
                .into_iter()
                .filter(|r| g.covers(r))
                .collect();
            let (page, next) = paginate(uri, repos);
            let mut resp = axum::Json(json!({ "repositories": page })).into_response();
            link_next(&mut resp, "/v2/_catalog", next);
            Ok(resp)
        }
        (Route::Tags(repo), Method::GET) => {
            require(grant, repo, false)?;
            let (page, next) = paginate(uri, reg.tags(repo).await?);
            let mut resp = axum::Json(json!({ "name": repo, "tags": page })).into_response();
            link_next(&mut resp, &format!("/v2/{repo}/tags/list"), next);
            Ok(resp)
        }
        (Route::Manifest(repo, r), method) => {
            let reference: Reference = r.parse().map_err(|e: String| {
                let code = if r.contains(':') {
                    "DIGEST_INVALID"
                } else {
                    "TAG_INVALID"
                };
                ApiError::new(StatusCode::BAD_REQUEST, code, e)
            })?;
            manifest(ctx, grant, repo, &reference, method, headers, body).await
        }
        (Route::Blob(repo, d), Method::GET | Method::HEAD) => {
            require(grant, repo, false)?;
            let digest: Digest = d
                .parse()
                .map_err(|e: String| ApiError::new(StatusCode::BAD_REQUEST, "DIGEST_INVALID", e))?;
            let size = reg
                .blob_size(repo, &digest)
                .await
                .ok_or(Error::BlobUnknown)?;
            let body = if parts.method == Method::HEAD {
                Body::empty()
            } else {
                let file = tokio::fs::File::open(reg.blob_path(&digest))
                    .await
                    .map_err(|_| Error::BlobUnknown)?;
                Body::from_stream(ReaderStream::with_capacity(file, 256 * 1024))
            };
            let mut resp = Response::new(body);
            let h = resp.headers_mut();
            h.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(v) = HeaderValue::from_str(&digest.to_string()) {
                h.insert("docker-content-digest", v);
            }
            Ok(resp)
        }
        (Route::Blob(..), _) => Err(ApiError::unsupported(
            "blobs are deleted by garbage collection (`ownlab registry gc`)",
        )),
        (Route::Uploads(repo), Method::POST) => {
            require(grant, repo, true)?;
            // Cross-repository mount: needs pull access to the source.
            if let (Some(d), Some(from)) = (query(uri, "mount"), query(uri, "from"))
                && let Ok(d) = d.parse::<Digest>()
                && valid_repository(&from)
                && require(grant, &from, false).is_ok()
                && reg.mount(repo, &from, &d).await?
            {
                return Ok(created(&format!("/v2/{repo}/blobs/{d}"), &d));
            }
            let digest = digest_param(uri)?;
            let id = reg.start_upload(repo).await?;
            // Monolithic upload: the whole blob in this request.
            if let Some(d) = digest {
                if let Err(e) = reg.finish(repo, &id, &d, body_reader(body)).await {
                    // The client never learns the upload's ID.
                    let _ = reg.cancel(repo, &id).await;
                    return Err(e.into());
                }
                return Ok(created(&format!("/v2/{repo}/blobs/{d}"), &d));
            }
            Ok(upload_response(StatusCode::ACCEPTED, repo, &id, 0))
        }
        (Route::Upload(repo, id), method) => {
            require(grant, repo, true)?;
            match method {
                Method::GET => {
                    let size = reg.upload_size(repo, id).await?;
                    Ok(upload_response(StatusCode::NO_CONTENT, repo, id, size))
                }
                Method::PATCH => {
                    let start = content_range_start(headers)?;
                    let size = match reg.append(repo, id, start, body_reader(body)).await {
                        Err(Error::RangeInvalid(size)) => {
                            let mut resp =
                                ApiError::from(Error::RangeInvalid(size)).into_response();
                            if let Ok(v) =
                                HeaderValue::from_str(&format!("0-{}", size.saturating_sub(1)))
                            {
                                resp.headers_mut().insert("range", v);
                            }
                            return Ok(resp);
                        }
                        r => r?,
                    };
                    Ok(upload_response(StatusCode::ACCEPTED, repo, id, size))
                }
                Method::PUT => {
                    let Some(d) = digest_param(uri)? else {
                        return Err(ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "DIGEST_INVALID",
                            "the digest query parameter is required",
                        ));
                    };
                    reg.finish(repo, id, &d, body_reader(body)).await?;
                    tracing::debug!(repo, digest = %d, "registry: blob uploaded");
                    Ok(created(&format!("/v2/{repo}/blobs/{d}"), &d))
                }
                Method::DELETE => {
                    reg.cancel(repo, id).await?;
                    Ok(StatusCode::NO_CONTENT.into_response())
                }
                _ => Err(ApiError::unsupported("method not allowed")),
            }
        }
        _ => Err(ApiError::unsupported("method not allowed")),
    }
}

async fn manifest(
    ctx: &Ctx,
    grant: Option<&Grant>,
    repo: &str,
    reference: &Reference,
    method: Method,
    headers: &HeaderMap,
    body: Body,
) -> R {
    let reg = &ctx.registry;
    match method {
        Method::GET | Method::HEAD => {
            require(grant, repo, false)?;
            let m = reg.manifest(repo, reference).await?;
            let len = m.bytes.len();
            let mut resp = if method == Method::HEAD {
                Response::new(Body::empty())
            } else {
                Response::new(Body::from(m.bytes))
            };
            let h = resp.headers_mut();
            h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
            if let Ok(v) = HeaderValue::from_str(&m.media_type) {
                h.insert(header::CONTENT_TYPE, v);
            }
            if let Ok(v) = HeaderValue::from_str(&m.digest.to_string()) {
                h.insert("docker-content-digest", v);
            }
            Ok(resp)
        }
        Method::PUT => {
            require(grant, repo, true)?;
            let content_type = headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let bytes = axum::body::to_bytes(body, MAX_MANIFEST)
                .await
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "SIZE_INVALID",
                        format!("manifests are limited to {MAX_MANIFEST} bytes"),
                    )
                })?;
            let d = reg
                .put_manifest(repo, reference, content_type.as_deref(), &bytes)
                .await?;
            tracing::info!(
                repo,
                reference = %reference,
                digest = %d,
                by = grant.map_or("", |g| g.name.as_str()),
                "registry: pushed"
            );
            Ok(created(&format!("/v2/{repo}/manifests/{d}"), &d))
        }
        Method::DELETE => {
            require(grant, repo, true)?;
            reg.delete_manifest(repo, reference).await?;
            Ok(StatusCode::ACCEPTED.into_response())
        }
        _ => Err(ApiError::unsupported("method not allowed")),
    }
}

/// `n` and `last` pagination of a sorted list: the page, and the last
/// entry of it if more follow.
fn paginate(uri: &Uri, mut all: Vec<String>) -> (Vec<String>, Option<(usize, String)>) {
    if let Some(last) = query(uri, "last") {
        all.retain(|x| *x > last);
    }
    let Some(n) = query(uri, "n").and_then(|n| n.parse::<usize>().ok()) else {
        return (all, None);
    };
    if all.len() <= n {
        return (all, None);
    }
    all.truncate(n);
    let next = all.last().cloned().map(|l| (n, l));
    (all, next)
}

fn link_next(resp: &mut Response, path: &str, next: Option<(usize, String)>) {
    if let Some((n, last)) = next
        && let Ok(v) = HeaderValue::from_str(&format!("<{path}?n={n}&last={last}>; rel=\"next\""))
    {
        resp.headers_mut().insert(header::LINK, v);
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    use super::*;

    struct TestAuth;

    impl Auth for TestAuth {
        fn authenticate(&self, _user: &str, password: &str) -> Option<Grant> {
            let grant = |push, repos: &[&str]| Grant {
                name: password.into(),
                push,
                repositories: repos.iter().map(|s| (*s).to_owned()).collect(),
            };
            match password {
                "pusher" => Some(grant(true, &[])),
                "puller" => Some(grant(false, &[])),
                "team" => Some(grant(true, &["team/*"])),
                _ => None,
            }
        }
        fn anonymous(&self) -> Option<Grant> {
            None
        }
    }

    fn basic(password: &str) -> String {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("ci:{password}"))
        )
    }

    struct Client {
        app: Router,
        _dir: tempfile::TempDir,
    }

    impl Client {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let reg = Arc::new(Registry::open(dir.path()).unwrap());
            Self {
                app: router(reg, Arc::new(TestAuth)),
                _dir: dir,
            }
        }

        async fn send(
            &self,
            method: &str,
            uri: &str,
            auth: Option<&str>,
            headers: &[(&str, &str)],
            body: Vec<u8>,
        ) -> (StatusCode, HeaderMap, Vec<u8>) {
            let mut b = axum::http::Request::builder().method(method).uri(uri);
            if let Some(a) = auth {
                b = b.header(header::AUTHORIZATION, basic(a));
            }
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            let resp = self
                .app
                .clone()
                .oneshot(b.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            let (parts, body) = resp.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes().to_vec();
            (parts.status, parts.headers, bytes)
        }
    }

    #[test]
    fn routes() {
        assert_eq!(route("/v2/"), Some(Route::Base));
        assert_eq!(route("/v2"), Some(Route::Base));
        assert_eq!(route("/v2/_catalog"), Some(Route::Catalog));
        assert_eq!(route("/v2/a/b/tags/list"), Some(Route::Tags("a/b")));
        assert_eq!(
            route("/v2/a/manifests/v1"),
            Some(Route::Manifest("a", "v1"))
        );
        assert_eq!(
            route("/v2/a/blobs/sha256:00"),
            Some(Route::Blob("a", "sha256:00"))
        );
        assert_eq!(route("/v2/a/blobs/uploads/"), Some(Route::Uploads("a")));
        assert_eq!(
            route("/v2/x/blobs/uploads/123"),
            Some(Route::Upload("x", "123"))
        );
        // `blobs` as a repository component.
        assert_eq!(
            route("/v2/x/blobs/blobs/sha256:00"),
            Some(Route::Blob("x/blobs", "sha256:00"))
        );
        assert_eq!(route("/v1/x"), None);
    }

    /// The model is `proofs/Ownlab/Registry.lean`.
    #[test]
    fn requests_are_understood_as_the_model_says() {
        for line in include_str!("../testdata/registry.txt").lines() {
            let l: Vec<&str> = line.split(' ').collect();
            if l[0] == "route" {
                let path = format!("/v2/{}", l[1]);
                let got = match route(&path) {
                    None => "none".to_owned(),
                    Some(Route::Tags(r)) => format!("tags {r}"),
                    Some(Route::Manifest(r, x)) => format!("manifest {r} {x}"),
                    Some(Route::Blob(r, x)) => format!("blob {r} {x}"),
                    Some(Route::Uploads(r)) => format!("uploads {r}"),
                    Some(Route::Upload(r, x)) => format!("upload {r} {x}"),
                    Some(r) => panic!("{line}: {r:?}"),
                };
                assert_eq!(got, l[2..].join(" "), "{line}");
            } else if l[0] == "may" {
                let repositories = l[2].split(',').filter(|r| *r != "none");
                let g = Grant {
                    name: String::new(),
                    push: l[1] == "true",
                    repositories: repositories.map(ToOwned::to_owned).collect(),
                };
                let may = |push| require(Some(&g), l[3], push).is_ok().to_string();
                assert_eq!([may(false), may(true)], [l[4], l[5]], "{line}");
                assert!(require(None, l[3], false).is_err());
            }
        }
    }

    #[test]
    fn grants() {
        let g = |repos: &[&str]| Grant {
            name: String::new(),
            push: false,
            repositories: repos.iter().map(|s| (*s).to_owned()).collect(),
        };
        assert!(g(&[]).covers("anything"));
        assert!(g(&["*"]).covers("a/b"));
        assert!(g(&["team/*"]).covers("team/app"));
        assert!(g(&["team/*"]).covers("team/a/b"));
        assert!(!g(&["team/*"]).covers("team"));
        assert!(!g(&["team/*"]).covers("teamx/app"));
        assert!(g(&["app"]).covers("app"));
        assert!(!g(&["app"]).covers("app2"));
    }

    /// A push as docker does it (chunked upload, then the manifest), a
    /// pull, and the access checks along the way.
    #[tokio::test]
    async fn push_and_pull() {
        let c = Client::new();

        // Without credentials: a challenge.
        let (status, headers, _) = c.send("GET", "/v2/", None, &[], vec![]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(headers[header::WWW_AUTHENTICATE], "Basic realm=\"ownlab\"");
        assert_eq!(
            c.send("GET", "/v2/", Some("wrong"), &[], vec![]).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            c.send("GET", "/v2/", Some("puller"), &[], vec![]).await.0,
            StatusCode::OK
        );

        // Pull-only tokens can't push.
        assert_eq!(
            c.send(
                "POST",
                "/v2/app/blobs/uploads/",
                Some("puller"),
                &[],
                vec![]
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        // Tokens limited to repositories can't push elsewhere.
        assert_eq!(
            c.send("POST", "/v2/app/blobs/uploads/", Some("team"), &[], vec![])
                .await
                .0,
            StatusCode::FORBIDDEN
        );

        // Chunked layer upload.
        let layer = b"layer-bytes".to_vec();
        let ld = Digest::of(&layer);
        let (status, headers, _) = c
            .send(
                "POST",
                "/v2/app/blobs/uploads/",
                Some("pusher"),
                &[],
                vec![],
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let loc = headers[header::LOCATION].to_str().unwrap().to_owned();
        let (status, headers, _) = c
            .send(
                "PATCH",
                &loc,
                Some("pusher"),
                &[("content-range", "0-4")],
                layer[..5].to_vec(),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(headers["range"], "0-4");
        // A chunk that doesn't follow on is refused with the current range.
        let (status, headers, _) = c
            .send(
                "PATCH",
                &loc,
                Some("pusher"),
                &[("content-range", "3-9")],
                layer[3..].to_vec(),
            )
            .await;
        assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(headers["range"], "0-4");
        let (status, headers, _) = c
            .send(
                "PUT",
                &format!("{loc}?digest={}", ld.to_string().replace(':', "%3A")),
                Some("pusher"),
                &[],
                layer[5..].to_vec(),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{headers:?}");
        assert_eq!(headers["docker-content-digest"], ld.to_string());

        // Monolithic config upload.
        let config = br#"{"config":{"Cmd":["sh"]}}"#.to_vec();
        let cd = Digest::of(&config);
        let (status, ..) = c
            .send(
                "POST",
                &format!("/v2/app/blobs/uploads/?digest={cd}"),
                Some("pusher"),
                &[],
                config.clone(),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);

        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": crate::OCI_MANIFEST,
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": cd.to_string(), "size": config.len() },
            "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar",
                         "digest": ld.to_string(), "size": layer.len() }],
        }))
        .unwrap();
        let (status, headers, body) = c
            .send(
                "PUT",
                "/v2/app/manifests/v1",
                Some("pusher"),
                &[("content-type", crate::OCI_MANIFEST)],
                manifest.clone(),
            )
            .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let md = Digest::of(&manifest);
        assert_eq!(headers["docker-content-digest"], md.to_string());

        // Pull it back.
        let (status, headers, body) = c
            .send("GET", "/v2/app/manifests/v1", Some("puller"), &[], vec![])
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], crate::OCI_MANIFEST);
        assert_eq!(body, manifest);
        let (status, headers, body) = c
            .send(
                "HEAD",
                &format!("/v2/app/manifests/{md}"),
                Some("puller"),
                &[],
                vec![],
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_LENGTH], manifest.len().to_string());
        assert_eq!(body, Vec::<u8>::new());
        let (status, _, body) = c
            .send(
                "GET",
                &format!("/v2/app/blobs/{ld}"),
                Some("puller"),
                &[],
                vec![],
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, layer);
        let (_, _, body) = c
            .send("GET", "/v2/app/tags/list", Some("puller"), &[], vec![])
            .await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            json!({ "name": "app", "tags": ["v1"] })
        );

        // Cross-repository mount, and the catalog a limited token sees.
        let (status, ..) = c
            .send(
                "POST",
                &format!("/v2/team/app/blobs/uploads/?mount={ld}&from=app"),
                Some("pusher"),
                &[],
                vec![],
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        let (_, _, body) = c
            .send("GET", "/v2/_catalog", Some("team"), &[], vec![])
            .await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            json!({ "repositories": ["team/app"] })
        );
        // ... and it can't read blobs of repositories it doesn't cover.
        assert_eq!(
            c.send(
                "GET",
                &format!("/v2/app/blobs/{ld}"),
                Some("team"),
                &[],
                vec![]
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        // Unknown things are reported in the spec's terms.
        let (status, _, body) = c
            .send("GET", "/v2/app/manifests/nope", Some("puller"), &[], vec![])
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(String::from_utf8_lossy(&body).contains("MANIFEST_UNKNOWN"));
        assert_eq!(
            c.send("GET", "/v2/Bad/tags/list", Some("puller"), &[], vec![])
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
}
