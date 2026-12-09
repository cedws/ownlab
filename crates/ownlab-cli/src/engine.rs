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
    pub fn name(self) -> &'static str {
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
            // Also covers `docker compose` and `docker buildx`. Podman's
            // `docker` emulation ignores DOCKER_HOST and would otherwise
            // run containers on the host itself; CONTAINER_HOST keeps it
            // pointed at the workload too.
            Self::Docker => vec![("DOCKER_HOST", url.clone()), ("CONTAINER_HOST", url)],
            // CONTAINER_HOST makes podman a remote client. `podman compose`
            // runs docker-compose (or podman-compose), which read
            // DOCKER_HOST, so set that too.
            Self::Podman => vec![("CONTAINER_HOST", url.clone()), ("DOCKER_HOST", url)],
        }
    }
}

/// The engine's socket isn't there: which workload and socket were meant.
/// The caller asks the daemon why ([`crate::explain_missing_socket`]).
#[derive(Debug)]
pub struct MissingSocket {
    pub engine: Engine,
    pub workload: ownlab_api::name::Name,
    pub socket_name: ownlab_api::name::Name,
    pub path: PathBuf,
}

impl std::fmt::Display for MissingSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "nothing is listening on {} (socket `{}` of workload `{}`)",
            self.path.display(),
            self.socket_name,
            self.workload
        )
    }
}

impl std::error::Error for MissingSocket {}

/// The forwarded socket the engine CLI should use.
fn socket(engine: Engine, project: &str, args: &EngineArgs) -> Result<PathBuf> {
    let workload = args
        .workload
        .clone()
        // An empty variable means unset (e.g. `OWNLAB_DOCKER_WORKLOAD=`).
        .or_else(|| std::env::var(engine.workload_var()).ok().filter(|w| !w.is_empty()))
        .unwrap_or_else(|| engine.name().to_owned());
    let socket_name = args.socket_name.as_deref().unwrap_or(engine.name());
    let project: ownlab_api::name::Name = project.parse().context("project")?;
    let workload: ownlab_api::name::Name = workload.parse().context("workload")?;
    let socket_name: ownlab_api::name::Name = socket_name.parse().context("socket name")?;
    let path =
        ownlab_client::forwarded_socket(project.as_str(), workload.as_str(), socket_name.as_str());
    if std::os::unix::net::UnixStream::connect(&path).is_err() {
        return Err(MissingSocket {
            engine,
            workload,
            socket_name,
            path,
        }
        .into());
    }
    Ok(path)
}

/// Is `docker` on PATH really Podman (a symlink to it, as podman-docker
/// and NixOS install it)? It speaks Podman's API, not Docker's.
fn docker_is_podman() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let docker = std::env::split_paths(&path)
        .map(|d| d.join("docker"))
        .find(|p| p.is_file())?;
    let target = std::fs::canonicalize(&docker).ok()?;
    (target.file_name()? == "podman").then_some(docker)
}

/// Replace this process with the engine's CLI. Returns only on failure.
pub fn exec(engine: Engine, project: &str, args: &EngineArgs) -> Result<u8> {
    if engine == Engine::Docker
        && let Some(docker) = docker_is_podman()
    {
        bail!(
            "`docker` here ({}) is Podman's Docker emulation, which can't drive a Docker \
             daemon; install the Docker CLI, or run Podman in the workload and use \
             `ownlab podman`",
            docker.display()
        );
    }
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
            [
                ("DOCKER_HOST", "unix:///x.sock".to_owned()),
                ("CONTAINER_HOST", "unix:///x.sock".to_owned())
            ]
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
