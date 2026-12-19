//! The command tree. Mirrors the README's quick start.

use std::path::PathBuf;

use bytesize::ByteSize;
use clap::{Args, Subcommand};

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the ownlab daemon (control plane).
    Daemon(DaemonArgs),

    // ----- workloads (imperative) -----
    /// Run a container (OCI image in a microVM).
    Run(RunArgs),
    /// List workloads and their instances.
    #[command(alias = "list")]
    Ls,
    /// Show a workload's logs.
    Logs(LogsArgs),
    /// Run a command inside a running instance.
    Exec(ExecArgs),
    /// Attach to an instance's serial console.
    Console(InstanceName),
    /// Print the host path of a workload's forwarded guest socket, e.g.
    /// `export DOCKER_HOST=unix://$(ownlab socket docker docker)`.
    Socket { workload: String, name: String },
    /// Run `docker` (and `docker compose`) against the Docker daemon in a
    /// workload, through its forwarded socket.
    #[command(disable_help_flag = true, disable_version_flag = true)]
    Docker(EngineArgs),
    /// Run `podman` (remote mode) against the Podman service in a workload,
    /// through its forwarded socket.
    #[command(disable_help_flag = true, disable_version_flag = true)]
    Podman(EngineArgs),
    /// Show daemon information.
    Info,
    /// Live CPU, memory, network, and disk usage of running instances.
    Top {
        /// Every project, not just the current one.
        #[arg(long, short)]
        all: bool,
        /// Print one sample and exit.
        #[arg(long)]
        once: bool,
        /// Seconds between updates.
        #[arg(long, short = 'n', default_value_t = 2.0)]
        interval: f64,
    },
    /// Stream lifecycle events and changes.
    Events {
        /// Every project, not just the current one.
        #[arg(long, short)]
        all: bool,
        /// Print past events and exit instead of following.
        #[arg(long)]
        no_follow: bool,
        /// Number of past events to show first.
        #[arg(long, default_value_t = 10)]
        tail: usize,
    },
    /// Show the daemon's Tailscale node (now `ownlab tailnet status`).
    #[command(hide = true)]
    Tailscale,
    /// Start a stopped workload.
    Start(WorkloadName),
    /// Stop a workload without deleting it.
    Stop(WorkloadName),
    /// Delete a workload and its ephemeral storage.
    Rm(RmArgs),

    /// Manage full virtual machines.
    #[command(subcommand)]
    Vm(VmCommand),
    /// Everything about workloads (`ls`, `logs`, `exec`, ... also work
    /// without the `workload` prefix).
    #[command(subcommand)]
    Workload(WorkloadCommand),
    /// Which destinations a workload may reach outside its networks.
    #[command(subcommand)]
    Egress(EgressCommand),
    /// The daemon's Tailscale node, and which workload ports it exposes.
    #[command(subcommand)]
    Tailnet(TailnetCommand),
    /// The web console.
    #[command(subcommand)]
    Web(WebCommand),
    /// List and delete projects.
    #[command(subcommand)]
    Project(ProjectCommand),
    /// Manage networks and who may reach whom on them.
    #[command(subcommand)]
    Network(NetworkCommand),
    /// Manage persistent volumes.
    #[command(subcommand)]
    Volume(VolumeCommand),
    /// Manage S3 buckets and grants.
    #[command(subcommand)]
    Bucket(BucketCommand),
    /// Manage secrets.
    #[command(subcommand)]
    Secret(SecretCommand),
    /// Inspect and trigger scheduled jobs.
    #[command(subcommand)]
    Job(JobCommand),
    /// Managed databases (Postgres): create, connect, stats, backups,
    /// restores.
    #[command(subcommand, alias = "database")]
    Db(crate::db::DbCommand),
    /// The built-in OCI registry (`[registry]` in config.toml): push images
    /// to it, run workloads from it.
    #[command(subcommand)]
    Registry(RegistryCommand),

    // ----- declarative -----
    /// Show what `apply` would change.
    Diff {
        #[arg(long, short, default_value = "ownlab.toml")]
        file: PathBuf,
        /// Also show deletions of resources the manifest doesn't mention.
        #[arg(long)]
        prune: bool,
    },
    /// Converge a project to the state described in a manifest.
    Apply {
        #[arg(long, short, default_value = "ownlab.toml")]
        file: PathBuf,
        /// Delete resources in the project that the manifest doesn't mention.
        #[arg(long)]
        prune: bool,
        /// Don't ask for confirmation.
        #[arg(long, short)]
        yes: bool,
    },
    /// Print a project's current desired state as a manifest.
    Export,

    // ----- agents -----
    /// Serve the Model Context Protocol on stdin/stdout, so an AI agent can
    /// drive ownlab through the daemon, e.g.
    /// `claude mcp add ownlab -- ownlab mcp`.
    Mcp(McpArgs),
}

impl Command {
    /// The subcommand's name, for messages.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Daemon(_) => "daemon",
            Self::Run(_) => "run",
            Self::Ls => "ls",
            Self::Logs(_) => "logs",
            Self::Exec(_) => "exec",
            Self::Console(_) => "console",
            Self::Socket { .. } => "socket",
            Self::Docker(_) => "docker",
            Self::Podman(_) => "podman",
            Self::Info => "info",
            Self::Top { .. } => "top",
            Self::Events { .. } => "events",
            Self::Tailscale => "tailscale",
            Self::Start(_) => "start",
            Self::Stop(_) => "stop",
            Self::Rm(_) => "rm",
            Self::Vm(_) => "vm",
            Self::Workload(_) => "workload",
            Self::Egress(_) => "egress",
            Self::Tailnet(_) => "tailnet",
            Self::Web(_) => "web",
            Self::Project(_) => "project",
            Self::Network(_) => "network",
            Self::Volume(_) => "volume",
            Self::Bucket(_) => "bucket",
            Self::Secret(_) => "secret",
            Self::Job(_) => "job",
            Self::Db(_) => "db",
            Self::Registry(_) => "registry",
            Self::Diff { .. } => "diff",
            Self::Apply { .. } => "apply",
            Self::Export => "export",
            Self::Mcp(_) => "mcp",
        }
    }
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// State directory. Defaults to `$XDG_DATA_HOME/ownlab`.
    #[arg(long, env = "OWNLAB_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
    /// Config file. Defaults to `$XDG_CONFIG_HOME/ownlab/config.toml`.
    #[arg(long, env = "OWNLAB_CONFIG")]
    pub config: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct McpArgs {
    /// Offer only tools that inspect, never ones that change anything (no
    /// exec, console, apply, create, delete, or S3 credentials).
    #[arg(long)]
    pub read_only: bool,
}

#[derive(Debug, Args)]
pub struct WorkloadName {
    /// The workload (see `ownlab ls`).
    pub name: String,
}

#[derive(Debug, Args)]
pub struct InstanceName {
    /// The workload (its newest running instance), or one of its instances
    /// (as `ownlab ls` lists them).
    pub name: String,
}

#[derive(Debug, Args)]
pub struct LogsArgs {
    /// Workload, or one of its instances (as `ownlab ls` lists them).
    pub name: String,
    /// Keep streaming new output.
    #[arg(long, short)]
    pub follow: bool,
    /// Show the output of the instance before the current one, e.g.
    /// why a restarting workload crashed.
    #[arg(long, conflicts_with = "follow")]
    pub previous: bool,
}

#[derive(Debug, Args)]
pub struct ExecArgs {
    /// Workload (its newest running instance), or one of its instances
    /// (as `ownlab ls` lists them).
    pub name: String,
    /// The command and its arguments, after `--`.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct RmArgs {
    /// Workloads to delete.
    #[arg(required = true)]
    pub names: Vec<String>,
    /// Delete running workloads too.
    #[arg(long, short)]
    pub force: bool,
}

/// `ownlab docker` / `ownlab podman`. Options go before the engine's own
/// arguments, which are passed through untouched (`--help` included; see
/// `ownlab help docker` for these options).
#[derive(Debug, Args)]
pub struct EngineArgs {
    /// Workload running the engine. Defaults to `docker` or `podman`, or
    /// `$OWNLAB_DOCKER_WORKLOAD` / `$OWNLAB_PODMAN_WORKLOAD`.
    #[arg(long, short = 'w')]
    pub workload: Option<String>,
    /// Name of the workload's forwarded socket (`--expose-socket NAME=...`).
    /// Defaults to the engine's name.
    #[arg(long = "socket-name")]
    pub socket_name: Option<String>,
    /// Arguments for the engine's CLI.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

/// Options shared by `run` and `vm create`.
#[derive(Debug, Args)]
pub struct InstanceArgs {
    /// Virtual CPUs.
    #[arg(long, default_value_t = 1)]
    pub cpus: u32,
    /// User data from a file (`-` for stdin). Served at
    /// `169.254.169.254/v1/user-data`; VMs also get it as cloud-init
    /// user-data.
    #[arg(long, value_name = "FILE")]
    pub user_data: Option<PathBuf>,
    /// Memory, e.g. `512MiB`.
    #[arg(long, default_value = "512MiB")]
    pub memory: ByteSize,
    /// Join a network (repeatable).
    #[arg(long = "network")]
    pub networks: Vec<String>,
    /// Publish a TCP port: `[BIND:]HOST:GUEST` (repeatable).
    #[arg(long = "port")]
    pub ports: Vec<String>,
    /// Allow egress: `host:port`, `cidr:port` (repeatable).
    #[arg(long = "egress")]
    pub egress: Vec<String>,
    /// Expose a port to the tailnet: `PORT[/tcp|udp]` (repeatable).
    #[arg(long = "tailnet")]
    pub tailnet: Vec<String>,
    /// Attach a volume: `VOLUME:/path[:ro]` (repeatable).
    #[arg(long = "volume")]
    pub volumes: Vec<String>,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Workload name. Generated if omitted.
    #[arg(long)]
    pub name: Option<String>,
    #[command(flatten)]
    pub instance: InstanceArgs,
    /// Set an env var: `KEY=value` or `KEY@secret=NAME` (repeatable).
    #[arg(long = "env", short = 'e')]
    pub env: Vec<String>,
    /// Run on a cron schedule instead of immediately.
    #[arg(long)]
    pub schedule: Option<String>,
    /// Restart policy: never, on-failure, always.
    #[arg(long)]
    pub restart: Option<String>,
    /// Remove the workload when it exits.
    #[arg(long)]
    pub rm: bool,
    /// Run in the background.
    #[arg(long, short)]
    pub detach: bool,
    /// OCI image reference.
    pub image: String,
    /// Command to run instead of the image's default.
    #[arg(last = true)]
    pub command: Vec<String>,
    /// Prepare the guest to run containers itself (Docker, Podman).
    #[arg(long)]
    pub nested_containers: bool,
    /// Make a guest Unix socket available on the host: `NAME=/guest/path`
    /// (repeatable). `ownlab socket <workload> <NAME>` prints its path.
    #[arg(long = "expose-socket", value_name = "NAME=PATH")]
    pub sockets: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum VmCommand {
    /// Create and boot a VM from a cloud image.
    Create {
        name: String,
        /// URL or path of a raw/qcow2 cloud image.
        #[arg(long)]
        image: String,
        /// Disk size (the image is grown to it).
        #[arg(long)]
        disk: Option<ByteSize>,
        /// SSH public key file to inject via cloud-init (repeatable).
        #[arg(long = "ssh-key")]
        ssh_keys: Vec<PathBuf>,
        #[command(flatten)]
        instance: InstanceArgs,
    },
}

#[derive(Debug, Subcommand)]
pub enum WorkloadCommand {
    /// List workloads and their instances.
    #[command(alias = "list")]
    Ls,
    /// Show a workload's logs.
    Logs(LogsArgs),
    /// Run a command inside a running instance.
    Exec(ExecArgs),
    /// Attach to an instance's serial console.
    Console(InstanceName),
    /// Start a stopped workload.
    Start(WorkloadName),
    /// Stop a workload without deleting it.
    Stop(WorkloadName),
    /// Delete a workload and its ephemeral storage.
    Rm(RmArgs),
    /// Now `ownlab egress allow|deny`.
    #[command(hide = true)]
    Egress {
        name: String,
        #[arg(long)]
        allow: Vec<String>,
        #[arg(long)]
        deny: Vec<String>,
    },
    /// Now `ownlab tailnet expose|unexpose`.
    #[command(hide = true)]
    Tailnet {
        name: String,
        #[arg(long)]
        allow: Vec<String>,
        #[arg(long)]
        deny: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum EgressCommand {
    /// Let a workload reach destinations outside its networks.
    Allow {
        /// The workload (see `ownlab ls`).
        workload: String,
        /// `host:port` (a name, or a wildcard like `*.example.com`),
        /// `cidr:port`, or `*:port`.
        #[arg(required = true)]
        destinations: Vec<String>,
    },
    /// Stop letting a workload reach destinations (as given to `allow`).
    Deny {
        /// The workload (see `ownlab ls`).
        workload: String,
        #[arg(required = true)]
        destinations: Vec<String>,
    },
    /// Show the destinations workloads may reach.
    Ls {
        /// Only this workload.
        workload: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProjectCommand {
    /// List projects. A project exists while it holds anything.
    Ls,
    /// Delete an empty project, clearing its job history and logs. Refused
    /// while it holds resources, trashed items, or database backups.
    Rm {
        /// The project.
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum WebCommand {
    /// Remove every passkey that signs in to the web console and sign
    /// everyone out. The next visitor registers a new passkey.
    Reset {
        /// Don't ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum TailnetCommand {
    /// Show the daemon's Tailscale node (login URL, routes, DNS).
    Status,
    /// Make workload ports reachable from the tailnet.
    Expose {
        /// The workload (see `ownlab ls`).
        workload: String,
        /// `PORT[/tcp|udp]`.
        #[arg(required = true)]
        ports: Vec<String>,
    },
    /// Stop exposing workload ports to the tailnet.
    Unexpose {
        /// The workload (see `ownlab ls`).
        workload: String,
        /// `PORT[/tcp|udp]`.
        #[arg(required = true)]
        ports: Vec<String>,
    },
    /// Show the ports workloads expose to the tailnet.
    Ls {
        /// Only this workload.
        workload: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum NetworkCommand {
    /// Create a network. Its members can't reach each other until allowed.
    Create {
        name: String,
        /// The network's address range (chosen automatically if omitted).
        #[arg(long)]
        subnet: Option<String>,
        /// Let members reach each other on any port.
        #[arg(long)]
        open: bool,
    },
    /// List networks.
    Ls,
    /// Delete a network (no workload may be on it).
    Rm { name: String },
    /// Let one workload reach another on this network, e.g.
    /// `ownlab network allow backend api db:5432/tcp`.
    Allow {
        network: String,
        /// The workload that connects.
        from: String,
        /// The workload and port it may connect to: `WORKLOAD:PORT[/tcp|udp]`.
        to: String,
    },
    /// Remove an allow rule (as given to `allow`).
    Deny {
        network: String,
        /// The workload that connects.
        from: String,
        /// `WORKLOAD:PORT[/tcp|udp]`.
        to: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum VolumeCommand {
    /// Create a persistent volume.
    Create {
        name: String,
        /// Size, e.g. `10GiB`.
        #[arg(long)]
        size: ByteSize,
    },
    /// List volumes and what they are attached to.
    Ls {
        /// List deleted volumes (kept in the trash) instead.
        #[arg(long)]
        deleted: bool,
    },
    /// Delete a volume. Its data is kept in the trash until `purge`d.
    Rm { name: String },
    /// Bring a deleted volume back with its data.
    Restore(RestoreArgs),
    /// Delete deleted volumes' data for good.
    Purge(PurgeArgs),
}

#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// Its name (the most recently deleted one of that name) or trash ID
    /// (`ls --deleted` shows them).
    pub name: String,
    /// Restore it under this name instead.
    #[arg(long = "as", value_name = "NAME")]
    pub as_name: Option<String>,
}

#[derive(Debug, Args)]
pub struct PurgeArgs {
    /// Names (every deleted one of that name) or trash IDs.
    #[arg(required_unless_present = "all")]
    pub names: Vec<String>,
    /// Purge everything of this kind in the project's trash.
    #[arg(long, conflicts_with = "names")]
    pub all: bool,
    /// Don't ask for confirmation.
    #[arg(long, short)]
    pub yes: bool,
}

#[derive(Debug, Subcommand)]
pub enum BucketCommand {
    /// Create an S3 bucket.
    Create { name: String },
    /// List buckets and their grants.
    Ls {
        /// List deleted buckets (kept in the trash) instead.
        #[arg(long)]
        deleted: bool,
    },
    /// Delete a bucket. Its objects are kept in the trash until `purge`d.
    Rm { name: String },
    /// Bring a deleted bucket back with its objects.
    Restore(RestoreArgs),
    /// Delete deleted buckets' objects for good.
    Purge(PurgeArgs),
    /// Give a workload access to a bucket.
    Grant {
        bucket: String,
        #[arg(long)]
        workload: String,
        /// read, write, or read-write.
        #[arg(long, default_value = "read")]
        access: String,
    },
    /// Take a workload's access to a bucket away.
    Revoke {
        bucket: String,
        #[arg(long)]
        workload: String,
    },
    /// Print admin S3 credentials as shell exports (for `aws`, `curl`, ...).
    Credentials,
}

#[derive(Debug, Subcommand)]
pub enum SecretCommand {
    /// Set a secret. The value is read from stdin.
    Set { name: String },
    /// List secrets (names only).
    Ls,
    /// Delete a secret.
    Rm { name: String },
}

#[derive(Debug, Subcommand)]
pub enum RegistryCommand {
    /// Show where the registry is reachable and how much it stores.
    Status,
    /// List repositories and their tags.
    Ls,
    /// Delete a tag (`REPO:TAG`), or an image and its tags (`REPO@DIGEST`).
    /// Their layers go with the next `gc`.
    Rm { reference: String },
    /// Delete layers and manifests no image refers to any more.
    Gc,
    /// Manage the tokens clients push and pull with.
    #[command(subcommand)]
    Token(RegistryTokenCommand),
}

#[derive(Debug, Subcommand)]
pub enum RegistryTokenCommand {
    /// Create a token. It is shown once; only a hash is kept.
    Create {
        name: String,
        /// Allow pushing (and deleting), not only pulling.
        #[arg(long)]
        push: bool,
        /// Only these repositories: a name, `prefix/*`, or `*`
        /// (repeatable). Defaults to all.
        #[arg(long = "repo", value_name = "PATTERN")]
        repositories: Vec<String>,
        /// Stop working after this long, e.g. `90d`.
        #[arg(long)]
        expires: Option<ownlab_api::resource::Duration>,
    },
    /// List tokens.
    Ls,
    /// Revoke a token.
    Rm { name: String },
}

#[derive(Debug, Subcommand)]
pub enum JobCommand {
    /// Show past runs of a scheduled workload.
    Runs { name: String },
    /// Start a run now, outside the schedule.
    Trigger { name: String },
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use crate::Cli;

    fn parses(args: &[&str]) {
        let mut argv = vec!["ownlab"];
        argv.extend_from_slice(args);
        if let Err(e) = Cli::try_parse_from(&argv) {
            panic!("`{}` should parse: {e}", args.join(" "));
        }
    }

    #[test]
    fn the_command_tree_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn commands_parse() {
        // Workload verbs work with and without the `workload` prefix.
        for prefix in [&[][..], &["workload"][..]] {
            for rest in [
                &["ls"][..],
                &["logs", "api", "-f"],
                &["exec", "api", "--", "sh"],
                &["stop", "api"],
                &["rm", "a", "b", "-f"],
            ] {
                let args: Vec<&str> = prefix.iter().chain(rest).copied().collect();
                parses(&args);
            }
        }
        parses(&["egress", "allow", "api", "example.com:443", "10.0.0.0/8:22"]);
        parses(&["egress", "deny", "api", "example.com:443"]);
        parses(&["egress", "ls"]);
        parses(&["tailnet", "status"]);
        parses(&["tailnet", "expose", "api", "8080/tcp"]);
        parses(&["tailnet", "ls", "api"]);
        parses(&["network", "allow", "backend", "api", "db:5432/tcp"]);
        parses(&["registry", "status"]);
        parses(&["registry", "rm", "team/app:v1"]);
        parses(&[
            "registry",
            "token",
            "create",
            "ci",
            "--push",
            "--repo",
            "team/*",
            "--expires",
            "90d",
        ]);
        assert!(
            Cli::try_parse_from([
                "ownlab",
                "registry",
                "token",
                "create",
                "ci",
                "--expires",
                "soon"
            ])
            .is_err()
        );
        parses(&["network", "deny", "backend", "api", "db:5432/tcp"]);
        for kind in ["volume", "bucket"] {
            parses(&[kind, "ls", "--deleted"]);
            parses(&[kind, "restore", "data"]);
            parses(&[kind, "restore", "data", "--as", "data2"]);
            parses(&[kind, "purge", "data", "k3x9a", "-y"]);
            parses(&[kind, "purge", "--all"]);
            assert!(Cli::try_parse_from(["ownlab", kind, "purge"]).is_err());
            assert!(Cli::try_parse_from(["ownlab", kind, "purge", "x", "--all"]).is_err());
        }
        // The old spellings still work.
        parses(&["tailscale"]);
        parses(&["workload", "egress", "api", "--allow", "example.com:443"]);
        parses(&["workload", "tailnet", "api", "--deny", "80"]);
    }

    #[test]
    fn destinations_are_required() {
        assert!(Cli::try_parse_from(["ownlab", "egress", "allow", "api"]).is_err());
        assert!(Cli::try_parse_from(["ownlab", "network", "allow", "backend", "api"]).is_err());
    }
}
