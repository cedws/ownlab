//! `ownlab registry`: the built-in OCI registry.

use anyhow::Result;
use ownlab_api::api::{
    RegistryGcReport, RegistryStatus, RegistryTokenCreated, RegistryTokenSpec, RegistryTokenView,
};
use ownlab_client::{QUERY, utf8_percent_encode};

use super::{Ctx, name, table};
use crate::commands::{RegistryCommand, RegistryTokenCommand};

pub async fn run(ctx: &Ctx, cmd: RegistryCommand) -> Result<()> {
    match cmd {
        RegistryCommand::Status => status(ctx).await,
        RegistryCommand::Ls => {
            let st: RegistryStatus = ctx.client.get("/v1/registry").await?;
            if ctx.json(&st.repositories)? {
                return Ok(());
            }
            let mut rows = vec![["REPOSITORY", "TAG", "DIGEST"].map(String::from).to_vec()];
            for r in st.repositories {
                if r.tags.is_empty() {
                    rows.push(vec![
                        r.name.clone(),
                        "<none>".into(),
                        format!("({} untagged)", r.manifests),
                    ]);
                }
                for (tag, digest) in r.tags {
                    rows.push(vec![r.name.clone(), tag, short(&digest)]);
                }
            }
            table(&rows);
            Ok(())
        }
        RegistryCommand::Rm { reference } => {
            ctx.client
                .delete(&format!(
                    "/v1/registry/images?reference={}",
                    utf8_percent_encode(&reference, QUERY)
                ))
                .await?;
            println!("deleted {reference} (its layers go with `ownlab registry gc`)");
            Ok(())
        }
        RegistryCommand::Gc => {
            let r: RegistryGcReport = ctx.client.post("/v1/registry/gc", &()).await?;
            if !ctx.json(&r)? {
                println!(
                    "deleted {} blob(s), {} (blobs pushed in the last hour are kept)",
                    r.blobs,
                    bytesize::ByteSize(r.bytes)
                );
            }
            Ok(())
        }
        RegistryCommand::Token(cmd) => token(ctx, cmd).await,
    }
}

fn short(digest: &str) -> String {
    digest.strip_prefix("sha256:").map_or_else(
        || digest.to_owned(),
        |h| format!("sha256:{}", &h[..h.len().min(12)]),
    )
}

async fn status(ctx: &Ctx) -> Result<()> {
    let st: RegistryStatus = ctx.client.get("/v1/registry").await?;
    if ctx.json(&st)? {
        return Ok(());
    }
    if !st.enabled {
        println!(
            "the built-in registry is disabled (set `enabled = true` under [registry] in config.toml)"
        );
        return Ok(());
    }
    println!(
        "endpoints:  {}",
        if st.endpoints.is_empty() {
            "-".into()
        } else {
            st.endpoints.join(", ")
        }
    );
    if let Some(e) = &st.tailnet_error {
        println!("tailnet:    {e}");
    }
    println!(
        "stored:     {} in {} repositories",
        bytesize::ByteSize(st.bytes),
        st.repositories.len()
    );
    println!(
        "anonymous:  {}",
        if st.anonymous_pull {
            "may pull"
        } else {
            "no access"
        }
    );
    println!("workloads run images from it as registry.ownlab.internal/REPO:TAG (or any endpoint)");
    Ok(())
}

async fn token(ctx: &Ctx, cmd: RegistryTokenCommand) -> Result<()> {
    match cmd {
        RegistryTokenCommand::Create {
            name: n,
            push,
            repositories,
            expires,
        } => {
            let spec = RegistryTokenSpec {
                name: name(&n)?,
                push,
                repositories,
                expires,
            };
            let c: RegistryTokenCreated = ctx.client.post("/v1/registry/tokens", &spec).await?;
            if ctx.json(&c)? {
                return Ok(());
            }
            eprintln!(
                "created registry token {} ({}{}{})",
                c.token.name,
                if c.token.push {
                    "push and pull"
                } else {
                    "pull only"
                },
                if c.token.repositories.is_empty() {
                    String::new()
                } else {
                    format!(", repositories {}", c.token.repositories.join(" "))
                },
                c.token
                    .expires_at
                    .map(|e| format!(", expires {}", e.date()))
                    .unwrap_or_default(),
            );
            eprintln!("it is shown only now; store it as a CI secret:");
            println!("{}", c.secret);
            if !c.endpoints.is_empty() {
                eprintln!("\nlog in with (any user name):");
                for e in &c.endpoints {
                    eprintln!("  docker login {e} -u ownlab --password-stdin");
                }
            }
            Ok(())
        }
        RegistryTokenCommand::Ls => {
            let ts: Vec<RegistryTokenView> = ctx.client.get("/v1/registry/tokens").await?;
            if ctx.json(&ts)? {
                return Ok(());
            }
            let mut rows = vec![
                ["TOKEN", "ACCESS", "REPOSITORIES", "CREATED", "EXPIRES"]
                    .map(String::from)
                    .to_vec(),
            ];
            let now = time::OffsetDateTime::now_utc();
            for t in ts {
                rows.push(vec![
                    t.name.to_string(),
                    if t.push { "push" } else { "pull" }.into(),
                    if t.repositories.is_empty() {
                        "*".into()
                    } else {
                        t.repositories.join(",")
                    },
                    t.created_at.date().to_string(),
                    t.expires_at.map_or_else(
                        || "never".into(),
                        |e| {
                            if e <= now {
                                format!("{} (expired)", e.date())
                            } else {
                                e.date().to_string()
                            }
                        },
                    ),
                ]);
            }
            table(&rows);
            Ok(())
        }
        RegistryTokenCommand::Rm { name: n } => {
            ctx.client
                .delete(&format!("/v1/registry/tokens/{}", name(&n)?))
                .await?;
            println!("revoked registry token {n}");
            Ok(())
        }
    }
}
