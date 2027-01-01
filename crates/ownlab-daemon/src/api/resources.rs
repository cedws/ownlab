//! What workloads use: the policy, volumes, buckets, secrets, and the trash.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use ownlab_api::api::{
    BucketView, Origin, PolicyParse, PolicySource, PolicyView, RestoreRequest, SecretValue,
    SecretView, TrashedView, VolumeView,
};
use ownlab_api::name::Name;
use ownlab_api::resource::{BucketSpec, VolumeSpec, WorkloadSpec};

use super::{ApiError, ConflictError, D, NotFoundError, R, name};
use crate::store::{BucketRecord, Project, SecretRecord, VolumeRecord};

pub(super) async fn get_policy(State(d): D, Path(project): Path<String>) -> R<Json<PolicyView>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    Ok(Json(policy_view(&project, &p)))
}

fn policy_view(project: &Name, p: &Project) -> PolicyView {
    PolicyView {
        project: project.clone(),
        source: p.policy.source.clone(),
        subnet: p.networks.values().next().and_then(|n| n.subnet6),
        origin: p.policy.origin,
    }
}

pub(super) async fn set_policy(
    State(d): D,
    Path(project): Path<String>,
    Json(body): Json<PolicySource>,
) -> R<Json<PolicyView>> {
    let project = name(&project)?;
    d.mutate(&project, |p| {
        p.policy = crate::store::PolicyRecord {
            source: body.source,
            origin: Origin::Cli,
        };
        Ok(())
    })
    .await?;
    let p = d.store.load_project(&project)?;
    Ok(Json(policy_view(&project, &p)))
}

/// What a policy text would mean for the project, without changing it.
pub(super) async fn parse_policy(
    State(d): D,
    Path(project): Path<String>,
    Json(body): Json<PolicySource>,
) -> R<Json<PolicyParse>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    let (policy, mut errors) = ownlab_api::policy::Policy::parse(&body.source);
    let endpoints = p.workloads.keys().collect();
    let buckets = p.buckets.keys().collect();
    errors.extend(policy.check(&endpoints, &buckets));
    errors.sort_by_key(|e| e.line);
    Ok(Json(PolicyParse { policy, errors }))
}

/// Refuse to delete what the project's policy names, quoting its rules
/// (they would no longer make sense).
pub(crate) fn refuse_if_in_policy(p: &Project, kind: &str, n: &Name) -> anyhow::Result<()> {
    let (policy, _) = ownlab_api::policy::Policy::parse(&p.policy.source);
    let lines: Vec<String> = policy
        .rules
        .iter()
        .filter(|r| r.names(n))
        .map(|r| format!("  {}: {r}", r.line))
        .collect();
    if lines.is_empty() {
        return Ok(());
    }
    anyhow::bail!(ConflictError(format!(
        "the policy names {kind} `{n}`; change these rules first (`ownlab policy edit`):\n{}",
        lines.join("\n")
    )))
}

/// Refuse to change by hand what a database made: it is managed with the
/// database (`ownlab db`).
pub(super) fn refuse_if_database(owner: Option<&Name>, kind: &str, n: &Name) -> anyhow::Result<()> {
    if let Some(db) = owner {
        anyhow::bail!(ConflictError(format!(
            "{kind} `{n}` belongs to database `{db}`; it changes with the database (`ownlab db`)"
        )));
    }
    Ok(())
}

/// Refuse to delete a resource that workloads still reference, naming them
/// (deleting it would leave the project invalid).
pub(crate) fn refuse_if_used(
    p: &Project,
    kind: &str,
    n: &Name,
    uses: impl Fn(&WorkloadSpec) -> bool,
) -> anyhow::Result<()> {
    let users: Vec<_> = p
        .workloads
        .values()
        .filter(|w| uses(&w.spec))
        .map(|w| format!("`{}`", w.spec.name))
        .collect();
    if users.is_empty() {
        return Ok(());
    }
    let s = if users.len() == 1 { "" } else { "s" };
    anyhow::bail!(ConflictError(format!(
        "{kind} `{n}` is used by workload{s} {}",
        users.join(", ")
    )))
}

pub(super) async fn list_volumes(
    State(d): D,
    Path(project): Path<String>,
) -> R<Json<Vec<VolumeView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    let rt = d.rt();
    Ok(Json(
        p.volumes
            .values()
            .map(|v| VolumeView {
                project: project.clone(),
                spec: v.spec.clone(),
                attached_to: rt
                    .instances
                    .values()
                    .find(|i| {
                        i.live() && i.status.project == project && i.volumes.contains(&v.spec.name)
                    })
                    .map(|i| i.status.name.clone()),
                origin: v.origin,
                database: v.database.clone(),
            })
            .collect(),
    ))
}

pub(super) async fn create_volume(
    State(d): D,
    Path(project): Path<String>,
    Json(spec): Json<VolumeSpec>,
) -> R<StatusCode> {
    let project = name(&project)?;
    d.mutate(&project, |p| {
        if p.volumes.contains_key(&spec.name) {
            anyhow::bail!(ConflictError(format!(
                "volume `{}` already exists",
                spec.name
            )));
        }
        p.volumes.insert(
            spec.name.clone(),
            VolumeRecord {
                spec,
                origin: Origin::Cli,
                database: None,
                from: None,
            },
        );
        Ok(())
    })
    .await?;
    Ok(StatusCode::CREATED)
}

/// Change a volume's size. It can only grow. Running instances that have it
/// attached get the space without a restart ([`crate::grow`]).
pub(super) async fn update_volume(
    State(d): D,
    Path((project, n)): Path<(String, String)>,
    Json(spec): Json<VolumeSpec>,
) -> R<StatusCode> {
    let (project, n) = (name(&project)?, name(&n)?);
    if spec.name != n {
        return Err(ApiError::bad("a volume can't be renamed"));
    }
    d.mutate(&project, |p| {
        let rec = p
            .volumes
            .get_mut(&n)
            .ok_or_else(|| NotFoundError(format!("volume `{n}`")))?;
        refuse_if_database(rec.database.as_ref(), "volume", &n)?;
        rec.spec = spec;
        rec.origin = Origin::Cli;
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Soft delete: the volume goes to the trash with its data (see
/// [`crate::trash`]).
pub(super) async fn delete_volume(
    State(d): D,
    Path((project, n)): Path<(String, String)>,
) -> R<Json<TrashedView>> {
    let (project, n) = (name(&project)?, name(&n)?);
    let view = crate::trash::delete(&d, &project, crate::trash::Kind::Volume, &n, |p| {
        refuse_if_database(
            p.volumes.get(&n).and_then(|v| v.database.as_ref()),
            "volume",
            &n,
        )?;
        // Checked under the write lock, so the check and the removal see
        // the same state.
        let in_use = d
            .rt()
            .instances
            .values()
            .any(|i| i.live() && i.status.project == project && i.volumes.contains(&n));
        if in_use {
            anyhow::bail!(ConflictError(format!(
                "volume `{n}` is attached to a running instance"
            )));
        }
        refuse_if_used(p, "volume", &n, |w| w.mounts.iter().any(|m| m.volume == n))
    })
    .await?;
    Ok(Json(view))
}

pub(super) async fn list_buckets(
    State(d): D,
    Path(project): Path<String>,
) -> R<Json<Vec<BucketView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    let mut out = Vec::new();
    for b in p.buckets.values() {
        let (objects, bytes) = d
            .objects
            .usage(project.as_str(), b.spec.name.as_str())
            .await;
        let grants = p
            .workloads
            .values()
            .flat_map(|w| {
                w.spec
                    .buckets
                    .iter()
                    .filter(|g| g.bucket == b.spec.name)
                    .map(|g| (w.spec.name.clone(), g.access))
            })
            .collect();
        out.push(BucketView {
            project: project.clone(),
            spec: b.spec.clone(),
            objects,
            bytes,
            grants,
            origin: b.origin,
        });
    }
    Ok(Json(out))
}

pub(super) async fn create_bucket(
    State(d): D,
    Path(project): Path<String>,
    Json(spec): Json<BucketSpec>,
) -> R<StatusCode> {
    let project = name(&project)?;
    d.mutate(&project, |p| {
        if p.buckets.contains_key(&spec.name) {
            anyhow::bail!(ConflictError(format!(
                "bucket `{}` already exists",
                spec.name
            )));
        }
        p.buckets.insert(
            spec.name.clone(),
            BucketRecord {
                spec,
                origin: Origin::Cli,
            },
        );
        Ok(())
    })
    .await?;
    Ok(StatusCode::CREATED)
}

/// Change a bucket's quota.
pub(super) async fn update_bucket(
    State(d): D,
    Path((project, n)): Path<(String, String)>,
    Json(spec): Json<BucketSpec>,
) -> R<StatusCode> {
    let (project, n) = (name(&project)?, name(&n)?);
    if spec.name != n {
        return Err(ApiError::bad("a bucket can't be renamed"));
    }
    d.mutate(&project, |p| {
        let rec = p
            .buckets
            .get_mut(&n)
            .ok_or_else(|| NotFoundError(format!("bucket `{n}`")))?;
        rec.spec = spec;
        rec.origin = Origin::Cli;
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Soft delete: the bucket goes to the trash with its objects (see
/// [`crate::trash`]).
pub(super) async fn delete_bucket(
    State(d): D,
    Path((project, n)): Path<(String, String)>,
) -> R<Json<TrashedView>> {
    let (project, n) = (name(&project)?, name(&n)?);
    let view = crate::trash::delete(&d, &project, crate::trash::Kind::Bucket, &n, |p| {
        refuse_if_in_policy(p, "bucket", &n)
    })
    .await?;
    Ok(Json(view))
}

pub(super) async fn list_trash(
    State(d): D,
    Path(project): Path<String>,
) -> R<Json<Vec<TrashedView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    let mut out = Vec::new();
    for (id, rec) in &p.trash {
        out.push(crate::trash::view(&d, &project, id, rec).await);
    }
    // Newest first.
    out.sort_by_key(|t| std::cmp::Reverse(t.deleted_at));
    Ok(Json(out))
}

pub(super) async fn restore_trashed(
    State(d): D,
    Path((project, id)): Path<(String, String)>,
    Json(req): Json<RestoreRequest>,
) -> R<StatusCode> {
    let project = name(&project)?;
    crate::trash::restore(&d, &project, &id, req.name).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Hard delete of a trash entry: the only way a volume's or bucket's data
/// is deleted.
pub(super) async fn purge_trashed(
    State(d): D,
    Path((project, id)): Path<(String, String)>,
) -> R<StatusCode> {
    let project = name(&project)?;
    crate::trash::purge(&d, &project, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn list_secrets(
    State(d): D,
    Path(project): Path<String>,
) -> R<Json<Vec<SecretView>>> {
    let project = name(&project)?;
    let p = d.store.load_project(&project)?;
    Ok(Json(
        p.secrets
            .iter()
            .map(|(n, s)| SecretView {
                project: project.clone(),
                name: n.clone(),
                database: s.database.clone(),
                updated_at: s.updated_at,
            })
            .collect(),
    ))
}

pub(super) async fn set_secret(
    State(d): D,
    Path((project, n)): Path<(String, String)>,
    Json(v): Json<SecretValue>,
) -> R<StatusCode> {
    let (project, n) = (name(&project)?, name(&n)?);
    d.mutate(&project, |p| {
        refuse_if_database(
            p.secrets.get(&n).and_then(|s| s.database.as_ref()),
            "secret",
            &n,
        )?;
        p.secrets.insert(
            n,
            SecretRecord {
                value: v.value,
                updated_at: time::OffsetDateTime::now_utc(),
                origin: Origin::Cli,
                database: None,
            },
        );
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete_secret(
    State(d): D,
    Path((project, n)): Path<(String, String)>,
) -> R<StatusCode> {
    let (project, n) = (name(&project)?, name(&n)?);
    d.mutate(&project, |p| {
        refuse_if_database(
            p.secrets.get(&n).and_then(|s| s.database.as_ref()),
            "secret",
            &n,
        )?;
        refuse_if_used(p, "secret", &n, |w| w.granted_secrets().any(|s| *s == n))?;
        p.secrets
            .remove(&n)
            .ok_or_else(|| NotFoundError(format!("secret `{n}`")))?;
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
