//! `ownlab drive`: the disks of a host that runs ownlab OS.

use anyhow::{Result, bail};
use bytesize::ByteSize;
use clap::Subcommand;
use ownlab_api::api::{DriveSetup, DriveState, DriveView, DrivesView};

use super::{Ctx, name, q, table};

#[derive(Debug, Subcommand)]
pub enum DriveCommand {
    /// List the host's drives, besides the one ownlab OS is on.
    Ls,
    /// Set up a drive for volumes. It goes on at the machine itself, where
    /// someone has to agree if there is anything on the drive.
    Add {
        /// The drive, e.g. `sdb`.
        device: String,
        /// What to call it.
        name: String,
    },
    /// Stop setting up a drive.
    Cancel,
    /// Forget a missing drive that won't come back.
    Forget { name: String },
}

pub async fn run(ctx: &Ctx, cmd: DriveCommand) -> Result<()> {
    match cmd {
        DriveCommand::Ls => {
            let view: DrivesView = ctx.client.get("/v1/drives").await?;
            if ctx.json(&view)? {
                return Ok(());
            }
            let head = ["DEVICE", "NAME", "SIZE", "FREE", "STATE", "MODEL"];
            let mut rows = vec![head.map(String::from).to_vec()];
            rows.extend(view.drives.iter().map(row));
            table(&rows);
            for d in &view.drives {
                let label = if d.name.is_empty() {
                    &d.device
                } else {
                    &d.name
                };
                if !d.error.is_empty() {
                    println!("{label}: {}", d.error);
                }
                if !d.contents.is_empty() {
                    println!("{label} has {}", d.contents);
                }
                if d.corrupted > 0 {
                    println!("{label} returned corrupted data {} times", d.corrupted);
                }
            }
            if let Some(prompt) = view.prompt {
                println!("At the machine: {prompt}");
            }
        }
        DriveCommand::Add { device, name: n } => {
            let view: DrivesView = ctx.client.get("/v1/drives").await?;
            let Some(drive) = view.drives.iter().find(|d| d.device == device) else {
                bail!("there is no drive `{device}` (see `ownlab drive ls`)");
            };
            ctx.client
                .post_unit(
                    &format!("/v1/drives/{}/setup", q(&drive.id)),
                    &DriveSetup { name: name(&n)? },
                )
                .await?;
            println!("setting up {device} as {n}; look at the machine's screen to go on");
        }
        DriveCommand::Cancel => ctx.client.post_no_content("/v1/drives/cancel").await?,
        DriveCommand::Forget { name: n } => {
            ctx.client.delete(&format!("/v1/drives/{}", q(&n))).await?;
            println!("forgot drive {n}");
        }
    }
    Ok(())
}

fn row(d: &DriveView) -> Vec<String> {
    let or_dash = |s: &str| if s.is_empty() { "-" } else { s }.to_owned();
    let state = match d.state {
        DriveState::Blank => "blank",
        DriveState::Used => "used",
        DriveState::SettingUp => "setting up",
        DriveState::Ready if d.encrypted => "ready, encrypted",
        DriveState::Ready => "ready",
        DriveState::Locked => "locked",
        DriveState::Missing => "missing",
        DriveState::Failed => "failed",
    };
    let free = if d.state == DriveState::Ready {
        ByteSize(d.free).to_string()
    } else {
        "-".into()
    };
    vec![
        or_dash(&d.device),
        or_dash(&d.name),
        ByteSize(d.size).to_string(),
        free,
        state.into(),
        or_dash(&d.model),
    ]
}
