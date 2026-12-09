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
    Logs {
        /// Workload, or one of its instances (as `ownlab ls` lists them).
        name: String,
        /// Keep streaming new output.
        #[arg(long, short)]
        follow: bool,
        /// Show the output of the instance before the current one, e.g.
        /// why a restarting workload crashed.
        #[arg(long, conflicts_with = "follow")]
        previous: bool,
    },
    /// Run a command inside a running instance.
    Exec {
        /// Workload (its newest running instance), or one of its instances
        /// (as `ownlab ls` lists them).
        name: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Attach to an instance's serial console.
    Console { name: String },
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
    /// Show the daemon's Tailscale node (login URL, routes, DNS).
    Tailscale,
    /// Start a stopped workload.
    Start { name: String },
    /// Stop a workload without deleting it.
    Stop { name: String },
    /// Delete a workload and its ephemeral storage.
    Rm {
        #[arg(required = true)]
        names: Vec<String>,
        /// Delete running workloads too.
        #[arg(long, short)]
        force: bool,
    },

    /// Manage full virtual machines.
    #[command(subcommand)]
    Vm(VmCommand),
    /// Change a workload's network policy.
    #[command(subcommand)]
    Workload(WorkloadCommand),
    /// Manage networks.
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
}

impl Command {
    /// The subcommand's name, for messages.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Daemon(_) => "daemon",
            Self::Run(_) => "run",
            Self::Ls => "ls",
            Self::Logs { .. } => "logs",
            Self::Exec { .. } => "exec",
            Self::Console { .. } => "console",
            Self::Socket { .. } => "socket",
            Self::Docker(_) => "docker",
            Self::Podman(_) => "podman",
            Self::Info => "info",
            Self::Top { .. } => "top",
            Self::Events { .. } => "events",
            Self::Tailscale => "tailscale",
            Self::Start { .. } => "start",
            Self::Stop { .. } => "stop",
            Self::Rm { .. } => "rm",
            Self::Vm(_) => "vm",
            Self::Workload(_) => "workload",
            Self::Network(_) => "network",
            Self::Volume(_) => "volume",
            Self::Bucket(_) => "bucket",
            Self::Secret(_) => "secret",
            Self::Job(_) => "job",
            Self::Diff { .. } => "diff",
            Self::Apply { .. } => "apply",
            Self::Export => "export",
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
    #[arg(long, default_value_t = 1)]
    pub cpus: u32,
    /// User data from a file (`-` for stdin). Served at
    /// `169.254.169.254/v1/user-data`; VMs also get it as cloud-init
    /// user-data.
    #[arg(long, value_name = "FILE")]
    pub user_data: Option<PathBuf>,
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
    /// Set an env var: `KEY=value` or `KEY@secret=NAME` (repeatable).
    #[arg(long = "env", short = 'e')]
    pub env: Vec<String>,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Workload name. Generated if omitted.
    #[arg(long)]
    pub name: Option<String>,
    #[command(flatten)]
    pub instance: InstanceArgs,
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
    /// Add or remove allowed egress destinations.
    Egress {
        name: String,
        #[arg(long)]
        allow: Vec<String>,
        #[arg(long)]
        deny: Vec<String>,
    },
    /// Expose ports to the tailnet, or stop exposing them.
    Tailnet {
        name: String,
        /// `PORT[/tcp|udp]` (repeatable).
        #[arg(long)]
        allow: Vec<String>,
        #[arg(long)]
        deny: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum NetworkCommand {
    Create {
        name: String,
        #[arg(long)]
        subnet: Option<String>,
        /// Let members reach each other on any port.
        #[arg(long)]
        open: bool,
    },
    Ls,
    Rm {
        name: String,
    },
    /// Allow one workload to reach another on this network.
    Allow {
        network: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        /// `PORT[/tcp|udp]`
        #[arg(long)]
        port: String,
    },
    /// Remove an allow rule.
    Deny {
        network: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        port: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum VolumeCommand {
    Create {
        name: String,
        #[arg(long)]
        size: ByteSize,
    },
    Ls,
    Rm {
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum BucketCommand {
    Create {
        name: String,
    },
    Ls,
    Rm {
        name: String,
    },
    /// Give a workload access to a bucket.
    Grant {
        bucket: String,
        #[arg(long)]
        workload: String,
        /// read, write, or read-write.
        #[arg(long, default_value = "read")]
        access: String,
    },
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
    Set {
        name: String,
    },
    Ls,
    Rm {
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum JobCommand {
    /// Show past runs of a scheduled workload.
    Runs { name: String },
    /// Start a run now, outside the schedule.
    Trigger { name: String },
}
