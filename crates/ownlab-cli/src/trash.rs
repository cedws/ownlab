//! Deleted volumes and buckets: `ls --deleted`, `restore`, and `purge`.

use std::io::IsTerminal;

use anyhow::{Result, bail};
use ownlab_api::api::{RestoreRequest, TrashedResource, TrashedView};

use super::{Ctx, age, name, table};
use crate::commands::{PurgeArgs, RestoreArgs};

/// The trash entries of `kind` (`volume` or `bucket`), newest first.
async fn entries(ctx: &Ctx, kind: &str) -> Result<Vec<TrashedView>> {
    let all: Vec<TrashedView> = ctx.client.get(&ctx.p("/trash")).await?;
    Ok(all
        .into_iter()
        .filter(|t| t.resource.kind() == kind)
        .collect())
}

/// Entries matching a trash ID, or else every entry of that name.
fn matching<'a>(entries: &'a [TrashedView], key: &str) -> Vec<&'a TrashedView> {
    if let Some(t) = entries.iter().find(|t| t.id == key) {
        return vec![t];
    }
    entries
        .iter()
        .filter(|t| t.resource.name().as_str() == key)
        .collect()
}

/// What `rm` prints.
pub fn deleted(t: &TrashedView) {
    let (kind, n) = (t.resource.kind(), t.resource.name());
    println!(
        "deleted {kind} {n}; its data is kept in the trash as {}\n  bring it back: ownlab {kind} \
         restore {n}\n  delete it for good: ownlab {kind} purge {n}",
        t.id
    );
}

pub async fn list(ctx: &Ctx, kind: &str) -> Result<()> {
    let ts = entries(ctx, kind).await?;
    if ctx.json(&ts)? {
        return Ok(());
    }
    let size = if kind == "volume" { "SIZE" } else { "QUOTA" };
    let mut rows = vec![
        ["ID", "NAME", size, "DATA", "DELETED", "BY"]
            .map(String::from)
            .to_vec(),
    ];
    for t in ts {
        let size = match &t.resource {
            TrashedResource::Volume(v) => v.size.to_string(),
            TrashedResource::Bucket(b) => b.quota.map_or_else(|| "-".into(), |q| q.to_string()),
        };
        rows.push(vec![
            t.id.clone(),
            t.resource.name().to_string(),
            size,
            bytesize::ByteSize(t.bytes).to_string(),
            format!("{} ago", age(Some(t.deleted_at))),
            super::kebab(&t.deleted_by),
        ]);
    }
    table(&rows);
    Ok(())
}

pub async fn restore(ctx: &Ctx, kind: &str, args: RestoreArgs) -> Result<()> {
    let ts = entries(ctx, kind).await?;
    // Newest first, so the first match of a name is the latest deleted.
    let Some(t) = matching(&ts, &args.name).into_iter().next() else {
        bail!(
            "no deleted {kind} `{}` (see `ownlab {kind} ls --deleted`)",
            args.name
        );
    };
    let req = RestoreRequest {
        name: args.as_name.as_deref().map(name).transpose()?,
    };
    ctx.client
        .post_unit(&ctx.p(&format!("/trash/{}/restore", t.id)), &req)
        .await?;
    let restored = req.name.as_ref().unwrap_or(t.resource.name());
    println!(
        "restored {kind} {restored} (deleted {} ago)",
        age(Some(t.deleted_at))
    );
    Ok(())
}

pub async fn purge(ctx: &Ctx, kind: &str, args: PurgeArgs) -> Result<()> {
    let ts = entries(ctx, kind).await?;
    let mut doomed: Vec<&TrashedView> = Vec::new();
    if args.all {
        doomed.extend(&ts);
    } else {
        for key in &args.names {
            let found = matching(&ts, key);
            if found.is_empty() {
                bail!("no deleted {kind} `{key}` (see `ownlab {kind} ls --deleted`)");
            }
            doomed.extend(found);
        }
    }
    doomed.sort_by(|a, b| a.id.cmp(&b.id));
    doomed.dedup_by(|a, b| a.id == b.id);
    if doomed.is_empty() {
        println!("no deleted {kind}s");
        return Ok(());
    }
    for t in &doomed {
        eprintln!(
            "  {} {} ({}, deleted {} ago)",
            t.id,
            t.resource.name(),
            bytesize::ByteSize(t.bytes),
            age(Some(t.deleted_at))
        );
    }
    if !args.yes {
        if !std::io::stdin().is_terminal() {
            bail!("refusing to purge without confirmation; pass --yes");
        }
        eprint!(
            "delete the data of these {} {kind}(s) for good? [y/N] ",
            doomed.len()
        );
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !answer.trim().eq_ignore_ascii_case("y") {
            bail!("aborted");
        }
    }
    for t in doomed {
        ctx.client
            .delete(&ctx.p(&format!("/trash/{}", t.id)))
            .await?;
        println!("purged {kind} {} ({})", t.resource.name(), t.id);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The model is `proofs/Ownlab/Edges.lean`.
    #[test]
    fn entries_are_found_as_the_model_says() {
        let entries = |l: &str| -> Vec<TrashedView> {
            let all = l.split(',').filter(|e| *e != "none");
            all.map(|e| {
                let (id, name) = e.split_once(':').unwrap();
                TrashedView {
                    project: "shop".parse().unwrap(),
                    id: id.into(),
                    resource: TrashedResource::Bucket(ownlab_api::resource::BucketSpec {
                        name: name.parse().unwrap(),
                        quota: None,
                    }),
                    deleted_at: time::OffsetDateTime::UNIX_EPOCH,
                    deleted_by: ownlab_api::api::Origin::Cli,
                    bytes: 0,
                }
            })
            .collect()
        };
        let ids = |l: &[&TrashedView]| l.iter().map(|t| t.id.clone()).collect::<Vec<_>>();
        for line in include_str!("../testdata/matching.txt").lines().skip(2) {
            let w: Vec<&str> = line.split(' ').collect();
            let (all, want) = (entries(w[0]), entries(w[2]));
            let want: Vec<&TrashedView> = want.iter().collect();
            assert_eq!(ids(&matching(&all, w[1])), ids(&want), "{line}");
        }
    }
}
