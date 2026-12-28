//! The built-in OCI registry ([`ownlab_registry`]), when `[registry]
//! enabled = true`: where it listens, who may use it, and how workloads run
//! images from it.
//!
//! - It listens on the namespace's loopback ([`LISTEN`]). Instances can't
//!   reach that; the host reaches it through a published port (like S3),
//!   and the tailnet through tailscaled's serve (HTTPS with the node's
//!   certificate; see [`crate::tailscale`]).
//! - Clients authenticate with tokens from `ownlab registry token create`
//!   (HTTP Basic, any user name). Only a hash of each token is stored.
//! - A workload whose image names this registry (`registry.ownlab.internal/
//!   app:v1`, or any of its [`endpoints`]) is built from the blobs on disk,
//!   without a network round trip.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode};
use ownlab_api::api::{
    RegistryGcReport, RegistryStatus, RegistryTokenCreated, RegistryTokenSpec, RegistryTokenView,
    RepositoryView,
};
use ownlab_api::name::Name;
use ownlab_registry::http::{Auth, Grant};
use ownlab_registry::{Registry, split_image, valid_repository};
use time::OffsetDateTime;

use crate::api::routes::{Api, admin, read, write};
use crate::api::{ApiError, R};
use crate::daemon::Daemon;
use crate::store::{RegistryTokenRecord, Store};

/// Where the registry listens inside the namespace.
pub const LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000);

/// A name that always means this registry in image references.
pub const ALIAS: &str = "registry.ownlab.internal";

/// Registry tokens from the store.
struct TokenAuth {
    store: Store,
    anonymous_pull: bool,
}

impl Auth for TokenAuth {
    fn authenticate(&self, _user: &str, password: &str) -> Option<Grant> {
        let now = OffsetDateTime::now_utc();
        let tokens = self
            .store
            .registry_tokens()
            .inspect_err(|e| tracing::warn!("registry: reading tokens: {e:#}"))
            .ok()?;
        // Compare against every token, so timing doesn't tell which exist.
        let mut found = None;
        for t in tokens {
            if ownlab_registry::token_matches(&t.hash, password) {
                found = Some(t);
            }
        }
        let t = found.filter(|t| t.expires_at.is_none_or(|e| e > now))?;
        Some(Grant {
            name: t.name.to_string(),
            push: t.push,
            repositories: t.repositories,
        })
    }

    fn anonymous(&self) -> Option<Grant> {
        self.anonymous_pull.then(|| Grant {
            name: "anonymous".into(),
            push: false,
            repositories: Vec::new(),
        })
    }
}

fn registry(d: &Daemon) -> Result<&Arc<Registry>, ApiError> {
    d.registry.as_ref().ok_or_else(|| {
        ApiError::conflict(format!(
            "the built-in registry is disabled; set `enabled = true` under [registry] in {}",
            d.cfg.config_file.display()
        ))
    })
}

/// Start serving the registry.
pub async fn serve(d: &Arc<Daemon>) -> Result<()> {
    let Some(reg) = d.registry.clone() else {
        return Ok(());
    };
    let listener = tokio::net::TcpListener::bind(LISTEN)
        .await
        .context("binding the registry")?;
    let auth = Arc::new(TokenAuth {
        store: d.store.clone(),
        anonymous_pull: d.cfg.settings.registry.anonymous_pull,
    });
    let router = ownlab_registry::http::router(reg, auth);
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, router).await {
            tracing::error!("registry: {e}");
        }
    });
    if d.store.registry_tokens().map_or(true, |t| t.is_empty())
        && !d.cfg.settings.registry.anonymous_pull
    {
        tracing::info!("registry: no tokens yet; create one with `ownlab registry token create`");
    }
    Ok(())
}

/// Where clients reach the registry: the published host port, and the
/// tailnet name once tailscaled serves it.
pub fn endpoints(d: &Daemon) -> Vec<String> {
    if d.registry.is_none() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let port = d.cfg.registry_port();
    if port != 0 {
        let bind = d.cfg.registry_bind();
        out.push(if bind.is_loopback() || bind.is_unspecified() {
            format!("localhost:{port}")
        } else {
            SocketAddr::new(bind, port).to_string()
        });
    }
    if let Some(url) = d
        .tailscale
        .as_ref()
        .and_then(crate::tailscale::Tailscale::registry_host)
    {
        out.push(url);
    }
    out
}

/// Whether a registry host in an image reference is this registry.
fn is_local_host(d: &Daemon, host: &str) -> bool {
    if host == ALIAS {
        return true;
    }
    let port = d.cfg.registry_port();
    let mut names: Vec<String> = endpoints(d);
    if port != 0 {
        names.push(format!("127.0.0.1:{port}"));
        names.push(format!("localhost:{port}"));
    }
    if let (Some(ts), Some(p)) = (d.tailscale.as_ref(), d.cfg.registry_tailnet_port())
        && let Some(dns) = ts.status().dns_name
    {
        names.push(dns.clone());
        names.push(format!("{dns}:{p}"));
    }
    names.iter().any(|n| n == host)
}

/// The container image `image`, from this registry if it names it, or
/// else pulled from wherever it is.
pub async fn pull(d: &Daemon, image: &str) -> Result<ownlab_image::ContainerImage> {
    if let Some((Some(host), repo, reference)) = split_image(image)
        && (host == ALIAS || (d.registry.is_some() && is_local_host(d, host)))
    {
        let Some(reg) = &d.registry else {
            bail!(
                "`{image}` names ownlab's built-in registry, which is disabled (`[registry] \
                 enabled` in {})",
                d.cfg.config_file.display()
            );
        };
        let resolved = reg
            .resolve_image(repo, &reference, ownlab_registry::host_arch())
            .await?;
        return d
            .images
            .build_local(
                image,
                ownlab_image::LocalImage {
                    digest: resolved.digest.to_string(),
                    config_json: resolved.config_json,
                    layers: resolved.layers,
                },
            )
            .await;
    }
    d.images.pull_container(image).await
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

type D = State<Arc<Daemon>>;

pub fn routes() -> Api {
    let tokens = "/v1/registry/tokens";
    Api::default()
        .route(
            Method::GET,
            "/v1/registry",
            read("registry", "The built-in registry and what is in it"),
            status,
        )
        .route(
            Method::GET,
            tokens,
            read(
                "list_registry_tokens",
                "Registry tokens, without their secrets",
            ),
            list_tokens,
        )
        .route(
            Method::POST,
            tokens,
            admin("create_registry_token", "Create a registry token"),
            create_token,
        )
        .route(
            Method::DELETE,
            "/v1/registry/tokens/{name}",
            admin("delete_registry_token", "Delete a registry token"),
            delete_token,
        )
        .route(
            Method::DELETE,
            "/v1/registry/images",
            write("delete_image", "Delete a tag or manifest"),
            delete_image,
        )
        .route(
            Method::POST,
            "/v1/registry/gc",
            write("registry_gc", "Delete blobs nothing uses"),
            gc,
        )
}

async fn status(State(d): D) -> Json<RegistryStatus> {
    let Some(reg) = &d.registry else {
        return Json(RegistryStatus::default());
    };
    let repositories = reg
        .summaries()
        .await
        .into_iter()
        .map(|r| RepositoryView {
            name: r.name,
            tags: r
                .tags
                .into_iter()
                .map(|(t, d)| (t, d.to_string()))
                .collect(),
            manifests: r.manifests,
        })
        .collect();
    Json(RegistryStatus {
        enabled: true,
        endpoints: endpoints(&d),
        anonymous_pull: d.cfg.settings.registry.anonymous_pull,
        tailnet_error: d
            .tailscale
            .as_ref()
            .and_then(crate::tailscale::Tailscale::registry_error),
        bytes: reg.usage().await,
        repositories,
    })
}

fn token_view(t: RegistryTokenRecord) -> RegistryTokenView {
    RegistryTokenView {
        name: t.name,
        push: t.push,
        repositories: t.repositories,
        created_at: t.created_at,
        expires_at: t.expires_at,
    }
}

async fn list_tokens(State(d): D) -> R<Json<Vec<RegistryTokenView>>> {
    registry(&d)?;
    let mut tokens = d.store.registry_tokens()?;
    tokens.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Json(tokens.into_iter().map(token_view).collect()))
}

/// A repository pattern of a token: a name, `prefix/*`, or `*`.
fn valid_pattern(p: &str) -> bool {
    p == "*" || valid_repository(p.strip_suffix("/*").unwrap_or(p))
}

async fn create_token(
    State(d): D,
    Json(spec): Json<RegistryTokenSpec>,
) -> R<Json<RegistryTokenCreated>> {
    registry(&d)?;
    if let Some(bad) = spec.repositories.iter().find(|p| !valid_pattern(p)) {
        return Err(ApiError::bad(format!(
            "`{bad}` is not a repository name, `prefix/*`, or `*`"
        )));
    }
    let secret = ownlab_registry::generate_token()?;
    let now = OffsetDateTime::now_utc();
    let expires_at = spec
        .expires
        .map(|e| {
            time::Duration::try_from(e.as_std())
                .ok()
                .and_then(|e| now.checked_add(e))
                .ok_or_else(|| ApiError::bad("expiry is too far away"))
        })
        .transpose()?;
    let rec = RegistryTokenRecord {
        name: spec.name,
        hash: ownlab_registry::hash_token(&secret),
        push: spec.push,
        repositories: spec.repositories,
        created_at: now,
        expires_at,
    };
    if !d.store.add_registry_token(&rec)? {
        return Err(ApiError::conflict(format!(
            "registry token `{}` already exists",
            rec.name
        )));
    }
    tracing::info!(token = %rec.name, push = rec.push, "registry: token created");
    Ok(Json(RegistryTokenCreated {
        token: token_view(rec),
        secret,
        endpoints: endpoints(&d),
    }))
}

async fn delete_token(State(d): D, Path(n): Path<String>) -> R<StatusCode> {
    registry(&d)?;
    let n: Name = n
        .parse()
        .map_err(|e: ownlab_api::name::InvalidName| ApiError::bad(e.to_string()))?;
    if !d.store.remove_registry_token(&n)? {
        return Err(ApiError::not_found(format!("registry token `{n}`")));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct ImageParams {
    /// `repo:tag` or `repo@digest`, optionally with this registry's host.
    reference: String,
}

/// Delete a tag, or a manifest (and its tags) by digest. Blobs go with the
/// next `gc`.
async fn delete_image(State(d): D, Query(q): Query<ImageParams>) -> R<StatusCode> {
    let reg = registry(&d)?;
    let (host, repo, reference) = split_image(&q.reference)
        .ok_or_else(|| ApiError::bad(format!("`{}` is not an image reference", q.reference)))?;
    if let Some(h) = host
        && !is_local_host(&d, h)
    {
        return Err(ApiError::bad(format!("`{h}` is not this registry")));
    }
    // A bare `repo` reads as `repo:latest`; deleting wants it spelled out.
    if !q
        .reference
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .contains(':')
    {
        return Err(ApiError::bad(format!(
            "name a tag or digest: `{repo}:TAG` or `{repo}@sha256:...`"
        )));
    }
    match reg.delete_manifest(repo, &reference).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(ownlab_registry::Error::ManifestUnknown) => {
            Err(ApiError::not_found(format!("image `{repo}:{reference}`")))
        }
        Err(e) => Err(anyhow::Error::from(e).into()),
    }
}

async fn gc(State(d): D) -> R<Json<RegistryGcReport>> {
    let reg = registry(&d)?;
    let r = reg
        .gc(ownlab_registry::GC_GRACE)
        .await
        .map_err(anyhow::Error::from)?;
    Ok(Json(RegistryGcReport {
        blobs: r.blobs,
        bytes: r.bytes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_patterns() {
        for ok in ["*", "app", "team/app", "team/*"] {
            assert!(valid_pattern(ok), "{ok}");
        }
        for bad in ["", "team/", "*/app", "Team/*", "../x"] {
            assert!(!valid_pattern(bad), "{bad}");
        }
    }

    /// The model is `proofs/Ownlab/Tokens.lean`.
    #[test]
    fn tokens_are_taken_as_the_model_says() {
        let now = OffsetDateTime::now_utc();
        for line in include_str!("../testdata/tokens.txt").lines().skip(2) {
            let (what, wanted) = line.split_once(" = ").unwrap();
            let l: Vec<&str> = what.split(' ').collect();
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&dir.path().join("db.redb")).unwrap();
            for t in l[1..].iter().filter(|t| **t != "none") {
                let f: Vec<&str> = t.split(':').collect();
                let hours = f[2].parse().ok().map(time::Duration::hours);
                let token = RegistryTokenRecord {
                    name: f[0].parse().unwrap(),
                    hash: ownlab_registry::hash_token(f[1]),
                    push: true,
                    repositories: Vec::new(),
                    created_at: now,
                    // The model's clock is at 5.
                    expires_at: hours.map(|h| now + h - time::Duration::hours(5)),
                };
                assert!(store.add_registry_token(&token).unwrap());
            }
            let auth = TokenAuth {
                store,
                anonymous_pull: false,
            };
            let got = auth.authenticate("x", l[0]).map(|g| g.name);
            assert_eq!(got.as_deref().unwrap_or("none"), wanted, "{line}");
        }
    }

    #[test]
    fn tokens_authenticate_until_they_expire() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db.redb")).unwrap();
        let now = OffsetDateTime::now_utc();
        let add = |name: &str, secret: &str, expires_at| {
            store
                .add_registry_token(&RegistryTokenRecord {
                    name: name.parse().unwrap(),
                    hash: ownlab_registry::hash_token(secret),
                    push: true,
                    repositories: vec!["team/*".into()],
                    created_at: now,
                    expires_at,
                })
                .unwrap()
        };
        assert!(add("ci", "s1", None));
        assert!(!add("ci", "other", None), "names are unique");
        assert!(add("old", "s2", Some(now - time::Duration::hours(1))));
        let auth = TokenAuth {
            store: store.clone(),
            anonymous_pull: false,
        };
        let g = auth.authenticate("whoever", "s1").unwrap();
        assert_eq!(g.name, "ci");
        assert!(g.push && g.covers("team/app") && !g.covers("app"));
        assert!(auth.authenticate("ci", "s2").is_none(), "expired");
        assert!(auth.authenticate("ci", "nope").is_none());
        assert!(auth.anonymous().is_none());
        assert!(store.remove_registry_token(&"ci".parse().unwrap()).unwrap());
        assert!(auth.authenticate("ci", "s1").is_none());
    }
}
