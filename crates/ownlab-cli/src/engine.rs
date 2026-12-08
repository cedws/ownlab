//! `ownlab docker` / `ownlab podman`: the engine's own CLI, pointed at the
//! engine running in a workload through the workload's forwarded socket.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::commands::EngineArgs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Docker,
    Podman,
}

impl Engine {
    fn name(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }

    fn workload_var(self) -> &'static str {
        match self {
            Self::Docker => "OWNLAB_DOCKER_WORKLOAD",
            Self::Podman => "OWNLAB_PODMAN_WORKLOAD",
        }
    }

    /// Environment pointing the engine's CLI at `socket`.
    fn env(self, socket: &Path) -> Vec<(&'static str, String)> {
        let url = format!("unix://{}", socket.display());
        match self {
            // Also covers `docker compose` and `docker buildx`.
            Self::Docker => vec![("DOCKER_HOST", url)],
            // CONTAINER_HOST makes podman a remote client. `podman compose`
            // runs docker-compose (or podman-compose), which read
            // DOCKER_HOST, so set that too.
            Self::Podman => vec![("CONTAINER_HOST", url.clone()), ("DOCKER_HOST", url)],
        }
    }
}

/// The forwarded socket the engine CLI should use.
fn socket(engine: Engine, project: &str, args: &EngineArgs) -> Result<PathBuf> {
    let workload = args
        .workload
        .clone()
        .or_else(|| std::env::var(engine.workload_var()).ok())
        .unwrap_or_else(|| engine.name().to_owned());
    let socket_name = args.socket_name.as_deref().unwrap_or(engine.name());
    let project: ownlab_api::name::Name = project.parse().context("project")?;
    let workload: ownlab_api::name::Name = workload.parse().context("workload")?;
    let socket_name: ownlab_api::name::Name = socket_name.parse().context("socket name")?;
    let path =
        ownlab_client::forwarded_socket(project.as_str(), workload.as_str(), socket_name.as_str());
    if std::os::unix::net::UnixStream::connect(&path).is_err() {
        bail!(
            "workload `{workload}` (project `{project}`) has no running `{socket_name}` socket \
             at {}.\nIs it running, with `--expose-socket {socket_name}=/path/to/{}.sock`? \
             Pick another workload with `ownlab {} -w <workload>`.",
            path.display(),
            engine.name(),
            engine.name(),
        );
    }
    Ok(path)
}

/// Replace this process with the engine's CLI. Returns only on failure.
pub fn exec(engine: Engine, project: &str, args: &EngineArgs) -> Result<u8> {
    let path = socket(engine, project, args)?;
    let err = std::process::Command::new(engine.name())
        .args(&args.args)
        .envs(engine.env(&path))
        .exec();
    if err.kind() == std::io::ErrorKind::NotFound {
        bail!(
            "`{}` is not installed (ownlab runs the engine, but its CLI must be in PATH)",
            engine.name()
        );
    }
    bail!("running {}: {err}", engine.name())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn podman_is_also_reachable_as_docker() {
        let env = Engine::Podman.env(Path::new("/run/s/podman.sock"));
        assert_eq!(
            env,
            [
                ("CONTAINER_HOST", "unix:///run/s/podman.sock".to_owned()),
                ("DOCKER_HOST", "unix:///run/s/podman.sock".to_owned()),
            ]
        );
        assert_eq!(
            Engine::Docker.env(Path::new("/x.sock")),
            [("DOCKER_HOST", "unix:///x.sock".to_owned())]
        );
    }

    #[test]
    fn engine_arguments_pass_through() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from([
            "ownlab", "-p", "shop", "docker", "-w", "dh", "run", "-p", "8080:80", "--rm", "--help",
            "nginx",
        ])
        .unwrap();
        assert_eq!(cli.project, "shop");
        let crate::commands::Command::Docker(a) = cli.command else {
            panic!("not docker");
        };
        assert_eq!(a.workload.as_deref(), Some("dh"));
        assert_eq!(a.args, ["run", "-p", "8080:80", "--rm", "--help", "nginx"]);

        let cli = crate::Cli::try_parse_from(["ownlab", "podman", "--version"]).unwrap();
        let crate::commands::Command::Podman(a) = cli.command else {
            panic!("not podman");
        };
        assert_eq!(a.args, ["--version"]);
    }
}
