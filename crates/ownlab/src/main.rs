//! The `ownlab` binary.
//!
//! One executable, three roles:
//!
//! - **guest init**: when running as PID 1 (inside an ownlab microVM), it
//!   becomes the guest init. It never parses CLI arguments in this mode.
//! - **daemon**: `ownlab daemon` runs the control plane.
//! - **CLI**: every other subcommand is a client of the daemon's API.

use std::process::ExitCode;

use clap::Parser;
use ownlab_cli::{Cli, Command};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

fn main() -> ExitCode {
    if std::process::id() == 1 {
        ownlab_guest::run();
    }

    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_env("OWNLAB_LOG").unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .finish()
        // Keeps nothing unless this turns out to be the daemon.
        .with(ownlab_daemon::SystemLog)
        .init();

    let result = match cli.command {
        Command::Daemon(args) => {
            ownlab_daemon::Config::resolve(args.data_dir, args.config, cli.socket)
                .and_then(|c| ownlab_daemon::run(&c))
                .map(|()| 0)
        }
        _ => ownlab_cli::run(cli),
    };

    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
