//! `ownlab snapshot` and `ownlab fork`.

use std::io::IsTerminal;

use anyhow::{Result, bail};
use bytesize::ByteSize;
use clap::{Args, Subcommand};
use ownlab_api::api::{ForkRequest, SnapshotView, TakeSnapshot, WorkloadView};

use super::{Ctx, age, name, q, table};

#[derive(Debug, Subcommand)]
pub enum SnapshotCommand {
    /// Save a running instance. It is paused meanwhile, for as long as
    /// copying its memory and disks takes.
    Create {
        workload: String,
        /// What to call the snapshot.
        #[arg(long)]
        name: Option<String>,
        /// Which instance, if the workload has several.
        #[arg(long)]
        instance: Option<String>,
    },
    /// List snapshots.
    Ls,
    /// Take a workload back to a snapshot. What it has done since is lost,
    /// but for its volumes' data, which goes to the trash.
    Restore {
        snapshot: String,
        /// Don't ask for confirmation.
        #[arg(long, short)]
        yes: bool,
    },
    /// Start a new workload from a snapshot.
    Fork {
        snapshot: String,
        /// The new workload's name.
        name: String,
    },
    /// Delete snapshots for good.
    Rm {
        #[arg(required = true)]
        snapshots: Vec<String>,
    },
}

#[derive(Debug, Args)]
pub struct ForkArgs {
    pub workload: String,
    /// The new workload's name.
    pub name: String,
    /// Which instance, if the workload has several.
    #[arg(long)]
    pub instance: Option<String>,
}

pub async fn run(ctx: &Ctx, cmd: SnapshotCommand) -> Result<()> {
    match cmd {
        SnapshotCommand::Create {
            workload,
            name: n,
            instance,
        } => {
            let req = TakeSnapshot {
                workload: name(&workload)?,
                name: n.as_deref().map(name).transpose()?,
                instance,
            };
            let s: SnapshotView = ctx.client.post(&ctx.p("/snapshots"), &req).await?;
            if !ctx.json(&s)? {
                println!(
                    "saved {} as snapshot {} ({})",
                    s.instance,
                    s.name,
                    ByteSize(s.bytes)
                );
            }
        }
        SnapshotCommand::Ls => {
            let all: Vec<SnapshotView> = ctx.client.get(&ctx.p("/snapshots")).await?;
            if ctx.json(&all)? {
                return Ok(());
            }
            let head = ["SNAPSHOT", "WORKLOAD", "KIND", "TAKEN", "DATA", "VOLUMES"];
            let mut rows = vec![head.map(String::from).to_vec()];
            rows.extend(all.iter().map(|s| {
                let volumes: Vec<_> = s.volumes.iter().map(ToString::to_string).collect();
                vec![
                    s.name.to_string(),
                    s.workload.to_string(),
                    s.kind.to_string(),
                    format!("{} ago", age(Some(s.created_at))),
                    ByteSize(s.bytes).to_string(),
                    if volumes.is_empty() {
                        "-".into()
                    } else {
                        volumes.join(", ")
                    },
                ]
            }));
            table(&rows);
        }
        SnapshotCommand::Restore { snapshot, yes } => {
            if !yes {
                if !std::io::stdin().is_terminal() {
                    bail!("refusing to restore without confirmation; pass --yes");
                }
                eprint!(
                    "go back to snapshot {snapshot}? what its workload did since is lost, but \
                     for its volumes' data, which goes to the trash [y/N] "
                );
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if !answer.trim().eq_ignore_ascii_case("y") {
                    bail!("aborted");
                }
            }
            let path = ctx.p(&format!("/snapshots/{}/restore", q(&snapshot)));
            let w: WorkloadView = ctx.client.post(&path, &()).await?;
            println!("restoring {} from snapshot {snapshot}", w.spec.name);
        }
        SnapshotCommand::Fork { snapshot, name: n } => {
            let path = format!("/snapshots/{}/fork", q(&snapshot));
            start_fork(ctx, &path, &n, None).await?;
        }
        SnapshotCommand::Rm { snapshots } => {
            for s in snapshots {
                ctx.client
                    .delete(&ctx.p(&format!("/snapshots/{}", q(&s))))
                    .await?;
                println!("deleted snapshot {s}");
            }
        }
    }
    Ok(())
}

pub async fn fork(ctx: &Ctx, args: ForkArgs) -> Result<()> {
    let path = format!("/workloads/{}/fork", q(&args.workload));
    start_fork(ctx, &path, &args.name, args.instance).await
}

async fn start_fork(ctx: &Ctx, path: &str, n: &str, instance: Option<String>) -> Result<()> {
    let req = ForkRequest {
        name: name(n)?,
        instance,
    };
    let w: WorkloadView = ctx.client.post(&ctx.p(path), &req).await?;
    if ctx.json(&w)? {
        return Ok(());
    }
    println!("starting {}", w.spec.name);
    for m in &w.spec.mounts {
        println!(
            "  its own copy of the data at {} is volume {}",
            m.path, m.volume
        );
    }
    Ok(())
}
