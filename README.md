# ownlab

A cloud in a box: containers, virtual machines, S3 object storage, and
deny-by-default networking on `cloud-hypervisor`, running completely rootless
from a single binary.

## Overview

`ownlab` packages three roles into one executable:

- **CLI**: imperative and declarative commands that talk to the daemon over a
  Unix socket.
- **Daemon**: a rootless control plane that supervises workloads, networks,
  storage, scheduling, DNS, S3, and instance metadata.
- **Guest init**: when executed as PID 1 inside a container microVM, `ownlab`
  mounts the root filesystem, configures networking, starts the workload, and
  serves the vsock agent for `exec` and graceful shutdown.

### Key Features

- **Containers and full VMs**: Run OCI container images in isolated
  `cloud-hypervisor` microVMs (read-only EROFS rootfs with an ephemeral ext4
  overlay) alongside full UEFI cloud-image VMs configured via `cloud-init`.
- **Rootless, deny-by-default networking**: The daemon runs inside an
  unprivileged user, network, and mount namespace. Its only way out is a
  built-in egress relay in a namespace of its own: it terminates each allowed
  flow (`TPROXY`), and the host-side supervisor opens the matching TCP or UDP
  socket on the host, so the kernel's own TCP/IP stack carries every flow. Workloads use routed TAP
  devices with atomic `nftables` rules,
  and source-address anti-spoofing. Each project has one policy, a few lines
  of text (or a graph in the web console), that says exactly what may talk
  to what: workloads, databases, buckets, and the internet, with
  hostname-aware egress filtering.
- **Declarative and imperative workflows**: Manage a project with an
  `ownlab.toml` manifest (`diff`, `apply`, `export`) or drive it interactively
  from the CLI. Both update the same reconciled desired state in `redb`.
- **Workloads that sleep**: One that nobody uses can be stopped, and is started
  again by the next connection, which waits for it.
- **Built-in S3 object storage**: SigV4-authenticated S3-compatible endpoint
  for both workloads and operators, with per-workload access from the policy
  and immediate revocation.
- **Instance metadata and OIDC identity**: Session-protected metadata service
  at `169.254.169.254` providing instance identity, user data, granted secrets,
  short-lived S3 credentials, and ES256-signed OIDC JWTs.
- **Managed Postgres**: `[[database]]` runs Postgres (Chainguard's image by
  default, or any image built like the official one) in its own microVM and
  volume with a generated password; workloads of the project connect by name.
  The daemon reads stats over SQL, with no agent in the container (activity,
  cache hits, tables, the costliest queries), and takes live logical backups
  on a schedule or on request that restore into any database of the project.
- **Scheduled jobs**: Cron-triggered workloads with IANA timezones, concurrency
  policies (`forbid`, `allow`, `replace`), timeouts, and run history.
- **Observability**: Live CPU, memory, network, and disk metrics (`ownlab top`),
  lifecycle event streaming (`ownlab events`), logs, `exec`, and VM serial
  consoles.
- **Built-in OCI registry** (optional): Push images from CI over the host or
  your tailnet (HTTPS with the node's certificate), with scoped tokens, and
  run workloads from it without a network round trip.
- **Soft deletion of storage**: Deleting a volume or bucket, by hand or with
  `apply --prune`, keeps its data in the project's trash until it is purged
  with a separate command.
- **Tailscale subnet routing and Services**: Optional isolated `tailscaled`
  inside ownlab's namespace, so the tailnet's own policy can say who reaches
  which workload, by name, and which devices a workload reaches. Workloads can
  also be served as Tailscale Services with their own name,
  HTTPS certificate, and access grants, without touching the host network or
  the host's own Tailscale node.
- **Web console**: A live web UI served over HTTPS on the tailnet and signed
  in with passkeys: workloads with live metrics, logs, a shell in containers
  and the serial console of VMs in the browser, forms to create and edit every
  resource and the daemon's settings, manifests, the registry, and the event
  log.
- **Agent control over MCP**: an optional Model Context Protocol server, built
  into the daemon. AI agents connect to it over the tailnet, sign in through
  the web console, and get only the access you approve.
- **Remote access**: `ownlab login` signs the CLI in to ownlab on another
  machine of the tailnet, approved in the web console and limited
  to what it needs. The API is described by [`openapi.json`](openapi.json).

## Requirements

- Linux (`x86_64` or `aarch64`) with `/dev/kvm` read/write access (for example,
  membership in the `kvm` group), unprivileged user namespaces enabled, and
  Landlock enabled (Linux 5.13+ with `landlock` in
  `/sys/kernel/security/lsm`). The kernel must also provide `veth` links and
  the nftables `tproxy` and `socket` expressions (built in or
  loadable as modules; stock distribution kernels have them).
- Required external tools in `PATH` (or configured under `[tools]`):
  - `cloud-hypervisor`
  - `mkfs.erofs`
  - `mkfs.ext4`
- Optional tools:
  - `qemu-img` and `genisoimage` (or `mkisofs` / `xorrisofs`) for full VMs.
  - `tailscaled` for Tailscale integration.
- Guest boot artefacts:
  - A Linux kernel to run containers. By default the daemon downloads a
    pinned release of [ownlab-kernel](https://github.com/cedws/ownlab-kernel)
    (`vmlinux-x86_64` or `Image-aarch64`, with everything ownlab needs built
    in) when it starts, checks its SHA-256, and caches it. Set `kernel` (and,
    if it needs them, `kernel_modules`) in `config.toml` to use your own
    uncompressed `vmlinux` or `Image`.
  - UEFI firmware to run full VMs. By default the daemon downloads a pinned
    release of cloud-hypervisor's edk2 build (`CLOUDHV.fd` on `x86_64`,
    `CLOUDHV_EFI.fd` on `aarch64`) the first time a VM starts, checks its
    SHA-256, and caches it. Set `firmware` in `config.toml` to use your own.

## Installation

### Pre-built binaries

Pre-built Linux binaries (`x86_64` and `aarch64`) are published on GitHub
Releases:

```sh
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/cedws/ownlab/releases/latest/download/ownlab-installer.sh | sh
```

### Nix

The flake builds ownlab with its web console and the tools it needs
(cloud-hypervisor, `mkfs.erofs`, `tailscaled`, and so on; ones already in
`PATH` are used first):

```sh
nix run github:cedws/ownlab -- daemon
nix build github:cedws/ownlab#ownlab-x86_64-linux    # or ownlab-aarch64-linux
```

Both packages build on either architecture: the other one is cross-compiled.
`nix develop` opens a shell with everything to work on ownlab.

### From source

Building from source requires Rust 1.91 or later, and Node.js 24 for the web
console (without it the daemon builds, and serves a note instead):

```sh
(cd web && npm ci && npm run build)
cargo build --release --locked
```

The resulting binary is at `target/release/ownlab`.

## Configuration

The daemon reads `$XDG_CONFIG_HOME/ownlab/config.toml` by default (override
with `--config` or `OWNLAB_CONFIG`). Every field is optional:

```toml
# Uncompressed kernel for container microVMs (default: a pinned ownlab-kernel
# release, downloaded and verified on first use)
# kernel = "/path/to/vmlinux"
# Optional /lib/modules/<version> matching `kernel` (ignored without it)
# kernel_modules = "/lib/modules/6.12.0"
# Container guests get at least enough memory to boot the kernel and the
# initramfs (logged at startup; about 192 MiB for a 70 MB distro kernel), even
# if a workload asks for less. A smaller kernel lowers that floor.

# UEFI firmware for full VMs (default: a pinned cloud-hypervisor edk2
# release, downloaded and verified on first use)
# firmware = "/path/to/CLOUDHV_EFI.fd"

# OIDC issuer URL placed into workload identity tokens
issuer = "http://metadata.ownlab.internal"

# Tailnet HTTPS port the operator S3 endpoint is served on (0 disables; needs
# [tailscale]). It is never published on the host.
s3_port = 9000

# IPv6 prefix instances get addresses from, a /64 per project (defaults to a
# random unique local /48, kept in keys/ipv6-prefix)
# ipv6_prefix = "fd12:3456:789a::/48"

# Default host bind address for published ports (defaults to 127.0.0.1)
bind = "127.0.0.1"

[tailscale]
enabled = false
hostname = "ownlab"
# auth_key_file = "/path/to/authkey"
# login_server = "https://headscale.example.com"
# ACL tags for the node (the auth key or the user logging in must own them)
# tags = ["tag:ownlab"]

[registry]
# Built-in OCI registry (see "OCI registry" below)
enabled = false
# Host port it is published on (0: tailnet only)
# port = 5000
# bind = "127.0.0.1"
# Also serve it on the tailnet over HTTPS (default: true when [tailscale] is)
# tailnet = true
# tailnet_port = 443
# Allow pulls without a token
# anonymous_pull = false

[web]
# The web console (see "Web console" below); needs [tailscale]
# enabled = true
# Tailnet HTTPS port (the registry shares it when both use 443)
# tailnet_port = 443
# Host port of the setup page, which only shows the tailnet login (0 disables)
# setup_port = 8090
# setup_bind = "0.0.0.0"

[mcp]
# MCP server for AI agents (see "Agent Control" below); needs the web console
enabled = false

[limits]
# Disk space each project may take (default: no limit; see "What one project
# can take" below)
# project_disk = "200GiB"
# Projects with a limit of their own
# project_disks = { shop = "1TiB" }

[metrics]
# Push OpenTelemetry metrics over OTLP/HTTP (protobuf) to this collector;
# they are posted to <url>/v1/metrics. Setting OTEL_EXPORTER_OTLP_ENDPOINT
# instead also enables them; OTEL_EXPORTER_OTLP_HEADERS etc. are honored.
# otlp_endpoint = "http://localhost:4318"
# interval = "60s"

[tools]
# Override tool paths if they are not in PATH
# cloud_hypervisor = "/usr/bin/cloud-hypervisor"
# mkfs_erofs = "/usr/bin/mkfs.erofs"
# mkfs_ext4 = "/usr/sbin/mkfs.ext4"
# qemu_img = "/usr/bin/qemu-img"
# genisoimage = "/usr/bin/genisoimage"
# tailscaled = "/usr/bin/tailscaled"
```

The web console's Settings page edits everything here but `[tools]`, keeping
the file's comments. The daemon reads the file when it starts, so a change
applies after a restart, which stops every instance and starts it again.

State is stored under `$XDG_DATA_HOME/ownlab` (`OWNLAB_DATA_DIR`) and runtime
sockets under `$XDG_RUNTIME_DIR/ownlab`, or `/tmp/ownlab-<uid>` if
`XDG_RUNTIME_DIR` is unset (`OWNLAB_SOCKET`). The daemon makes both
directories private to your user (mode `0700`) and refuses to start if
someone else owns them. Global CLI flags
include `-p` / `--project` (`OWNLAB_PROJECT`, default `default`) and `-o json`
for machine-readable output. Logging verbosity is controlled by `OWNLAB_LOG`.

## Quick Start

Start the daemon in a terminal (or as a user service):

```sh
ownlab daemon
```

### Imperative workflow

Run a one-off container and follow its output:

```sh
ownlab run --rm docker.io/library/alpine:3.21 -- echo "hello from microVM"
```

Create a persistent volume, secret, and services with explicit
connectivity:

```sh
ownlab volume create pgdata --size 20GiB
printf 's3cr3t' | ownlab secret set pg-pass

ownlab run -d --name db \
  --cpus 2 --memory 2GiB \
  --volume pgdata:/var/lib/postgresql/data \
  -e POSTGRES_PASSWORD@secret=pg-pass \
  docker.io/library/postgres:17

ownlab run -d --name api \
  --port 8080:80 \
  --egress api.stripe.com:443 \
  ghcr.io/example/api:latest

ownlab policy allow 'api -> db:5432'
ownlab policy show
```

(`--egress` adds `api -> internet: api.stripe.com:443` to the policy.)

Inspect and interact with running workloads:

```sh
ownlab ls
ownlab logs api -f
ownlab logs api --previous   # output of the instance before (e.g. a crash)
ownlab exec api -- sh
ownlab exec api-7f3k2 -- sh  # one replica: instance names as `ownlab ls` lists them
```

Boot a full VM from a cloud image and attach to its serial console (detach with
`Ctrl-]`):

```sh
ownlab vm create box \
  --image https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img \
  --disk 20GiB \
  --ssh-key ~/.ssh/id_ed25519.pub

ownlab console box
```

VMs are set up through `cloud-init` (the usual cloud images run it): besides
your `--user-data` and SSH keys, volumes are mounted at their paths (through
`/etc/fstab`). A VM runs a whole OS, so it has no workload `env`; set up its
environment in its user-data, and read secrets from the metadata service.

As on a cloud, a VM's cloud-init instance-id stays with its disk: user-data,
SSH host keys, and the rest of cloud-init's first-boot setup happen once.
Restarting, resizing, or editing `user_data` doesn't repeat them (recreate the
VM to start over with new user-data). Network settings are applied on every
boot, so a changed address takes effect at the next restart. Changing a VM's
SSH keys or volumes makes a new instance-id, so they're set up at its next
boot (with new SSH host keys). Changing its `image` keeps the disk, made from
the old image: recreate the VM to start over from the new one.

Images are downloaded once and kept while a workload names them or a VM's disk
is based on them, and for a week after their last use.

### Declarative workflow

A project can be described in an `ownlab.toml` manifest (see
`examples/ownlab.toml` for a complete example):

```toml
project = "shop"

# Who may talk to whom (see "Networking and DNS").
policy = """
api -> db:5432
api -> internet: api.stripe.com:443
api -> bucket:uploads (read-write)
"""

[[volume]]
name = "pgdata"
size = "20GiB"

[[bucket]]
name = "uploads"

[[secret]]
name     = "pg-pass"
from_env = "SHOP_PG_PASSWORD"

[[workload]]
name     = "db"
kind     = "container"
image    = "docker.io/library/postgres:17"
cpus     = 2
memory   = "2GiB"
restart  = "always"

  [workload.env]
  POSTGRES_PASSWORD = { secret = "pg-pass" }

  [[workload.mounts]]
  volume = "pgdata"
  path   = "/var/lib/postgresql/data"

  # Optional throughput limits (per second)
  [workload.limits]
  disk_bandwidth    = "100MiB"  # across all disks
  disk_iops         = 2000      # across all disks
  network_bandwidth = "50MiB"   # per interface, each direction

[[workload]]
name     = "api"
kind     = "container"
image    = "ghcr.io/example/api:latest"

  [[workload.ports]]
  host  = 8080
  guest = 80
```

Preview, converge, or export a project's desired state:

```sh
export SHOP_PG_PASSWORD=change-me
ownlab diff -f examples/ownlab.toml
ownlab apply -f examples/ownlab.toml
ownlab -p shop export
```

Pass `--prune` to `ownlab apply` to remove resources in the project that are not
listed in the manifest, and `--yes` to skip confirmation. Pruned volumes and
buckets keep their data in the trash (see below).

### Deleting volumes and buckets

Deleting a volume or bucket never deletes its data. `ownlab volume rm`,
`ownlab bucket rm`, and `ownlab apply --prune` move it to the project's trash:
the name is free again at once, the data stays on disk, and it can be brought
back. Deleting the data is always a request of its own:

```sh
ownlab volume rm pgdata                       # deleted; data kept in the trash
ownlab volume ls --deleted                    # ID, name, size, data, when, by whom
ownlab volume restore pgdata                  # back, with its data
ownlab volume restore pgdata --as pgdata-old  # back, beside a new `pgdata`
ownlab volume purge pgdata                    # delete the data for good (asks first)
ownlab bucket purge --all --yes               # every deleted bucket in the project
```

`restore` and `purge` take a name (the most recent deleted one of that name
for `restore`, every one for `purge`) or a trash ID. A volume must not be
attached to a running instance or mounted by a workload to be deleted, as
before.

### Snapshots and forks

A snapshot saves a running instance whole: its memory, its disk, and its
volumes, all of the same moment. A workload can go back to it, and copies
(forks) can start from it:

```sh
ownlab snapshot create api --name before-upgrade
ownlab snapshot ls
ownlab snapshot restore before-upgrade        # back to it (asks first)
ownlab snapshot fork before-upgrade api-test  # a new workload from it
ownlab fork api api-test                      # the same, of `api` as it is now
ownlab snapshot rm before-upgrade
```

The instance is paused while its memory and disks are copied, which takes
longer the more data it has. Restoring loses what the workload did since,
but for its volumes' data, which goes to the trash.

A fork gets a name, addresses, and copies of the volumes of its own
(`api-test-data` for `data`), but no published ports or Tailscale service.
The policy applies to it by its new name, so it may reach less than the
original.

- **Containers** go on from memory, with every process where it was.
  Connections to others are cut, and `OWNLAB_INSTANCE` still names the
  original. A fork has everything the original had in memory, secrets and
  the state of programs' own random number generators included.
- **VMs** are restored from memory too. A fork of one boots from its disk, as
  after a power cut, and cloud-init sets it up as a new machine, with SSH host
  keys of its own. Its `/etc/machine-id` stays the original's.
- A container's snapshot only works with the version of cloud-hypervisor and
  the kind of CPU it was taken with. A VM boots from its disk if they changed.
- It is a one-off start: when an instance that came from a snapshot is
  restarted, it boots like any other.
- Changing the workload before it has started from a snapshot, or `ownlab start`,
  makes it boot without the snapshot's memory. Its volumes, and a VM's disk, are
  still the snapshot's. The snapshot can't be deleted until they are copied.
- Databases have backups instead, and jobs can't be saved.

A project exists while it holds anything, and is deleted once it is empty:

```sh
ownlab project ls                             # every project
ownlab project rm shop                        # refused while it holds anything
```

Deleting a project never deletes data either: it is refused while the
project has resources, trashed items, snapshots, or database backups, and says which.
Once empty, deleting it clears its job history and logs. The web console's
project menu does the same, listing what is left with links to delete it.

Most workload changes replace its instances. Changes to the policy apply in
place, and on x86_64 so do changes to `cpus` and
`memory`: running instances are resized live (CPU and virtio-mem hotplug).
If an instance can't be resized live, for example because the guest doesn't
support hotplug, it is replaced instead.

### Growing storage

A volume's `size`, a VM's `disk`, and a database's `storage` can be raised,
never lowered. Volumes and databases grow while they are in use, without a
restart, and so do the file systems on them, except on a volume mounted in a full
VM: run `resize2fs` on its device there. Changing a VM's `disk` restarts the VM.
`ownlab events` says when a volume has `grown`. If that fails (`grow-failed`), it
grows when its workload next starts. A volume that is only mounted read-only
grows once something mounts it writable.

### Drives

Only on ownlab OS, which builds ownlab with the `os` feature
(`cargo build --release --features os`): volumes and databases can be stored on
other drives of the machine.

```sh
ownlab drive ls                 # the machine's other drives
ownlab drive add sdb tank       # goes on at the machine's own screen
ownlab volume create media --size 500GiB --drive tank
```

In a manifest that is `drive = "tank"` in a `[[volume]]` or `[[database]]`. It is
fixed when the volume or database is created. While a drive isn't connected, what
uses its volumes doesn't start; nothing is made in their place.

On a drive, a volume is the file `volumes/<project>/<name>.ext4`. If the
machine's own disk is lost, create the volume again with the same project, name,
and drive, and its data is there.

### VM sandboxing and guest health

Every instance runs in its own `cloud-hypervisor` process, which a guest that
breaks out of its VM would have to get out of as well. Each one has:

- its own user, mount, PID, network, IPC, and UTS namespaces, and no
  capabilities. It sees its own VM's files and nothing else of the host's, no
  other process, and no network: the daemon hands it its TAP devices opened;
- cloud-hypervisor's seccomp filter, and Landlock on top of the mounts.

It ends with the daemon. The daemon also follows each VMM's lifecycle events:

- A container whose guest reboots or panics (which means its init or kernel
  crashed) is marked as failed instead of silently booting its workload again.
- A full VM's reboots and kernel panics (via `pvpanic`) appear in
  `ownlab events`, and a virtio watchdog resets a VM whose watchdog daemon
  stops responding.
- Guests return freed memory to the host (virtio-balloon free page reporting).

### What one project can take

Projects share the host, so what one of them can take is limited, whatever its
instances do:

| | Instance | Project | Host |
| --- | --- | --- | --- |
| TCP connections to the internet, and as many UDP flows | 1,024 | 4,096 | 16,384 |
| DNS queries being answered | 32 | 256 | 2,048 |
| Connections to the metadata service, and as many to S3 | 256 | 1,024 | 4,096 |
| Tailnet connections being decided on, each way | 128 | 256 | 1,024 |
| Answers of DNS remembered for hostname rules | | 16,384 | 65,536 |
| Connections the kernel tracks, for IPv4 and for IPv6 | | 1/8 of the host's `nf_conntrack_max`, at most 16,384 | |

An instance's IPv4 and IPv6 addresses count separately. The first row is lower
if the daemon may only have few files open (`ulimit -Hn` below 262,144).

Disk space has no limit unless you set one: `project_disk` in `[limits]`. Disks
are sparse and take space only as they are written to, when it is too late to
refuse it. So volumes, scratch disks (2 GiB unless the workload says otherwise),
and VM disks count with their full size, for every replica. Buckets, snapshots,
backups, and the trash count with what they take. A change that would go past the
limit is refused, and so are uploads to buckets (`QuotaExceeded`). If the limits
of all projects together fit on the disk, none of them can fill it for the others.

- VMs need a `disk` size then, no smaller than their image.
- Images and the registry don't count: projects share them. Nor do logs, which
  have a limit of their own.
- Setting a limit below what a project has doesn't take anything from it. It
  just can't grow.

A bucket's own `quota` holds with or without it.

### Docker and Podman in a microVM (experimental)

A container workload can run its own container engine, and its API socket
can be forwarded to the host. Ordinary `docker` / `docker compose` commands
then work against a Docker daemon that is isolated in its own microVM, with
its own kernel:

```sh
ownlab volume create dockerdata --size 20GiB
ownlab run -d --name docker --cpus 2 --memory 2GiB \
  --nested-containers \
  --expose-socket docker=/var/run/docker.sock \
  --volume dockerdata:/var/lib/docker \
  --egress 0.0.0.0/0:443 --port 8080:8080 \
  -e DOCKER_TLS_CERTDIR= \
  docker.io/library/docker:dind -- dockerd -H unix:///var/run/docker.sock

ownlab docker compose up -d        # or: export DOCKER_HOST=unix://$(ownlab socket docker docker)
```

`ownlab docker …` and `ownlab podman …` run the engine's own CLI (which must
be installed; `ownlab docker` refuses Podman's `docker` emulation, which
can't talk to a Docker daemon) with `DOCKER_HOST` / `CONTAINER_HOST` pointing at the forwarded
socket of the `docker` / `podman` workload; everything after the subcommand
is passed through. Pick another workload with `-w NAME` (before the engine's
arguments) or `$OWNLAB_DOCKER_WORKLOAD` / `$OWNLAB_PODMAN_WORKLOAD`, and
another socket with `--socket-name`. `ownlab help docker` shows these
options; `ownlab docker --help` is Docker's help.

Podman works the same way. The `quay.io/podman/stable` image is built to run
unprivileged inside another engine and turns off container networking,
namespaces, and cgroups; in a microVM Podman is root on its own kernel, so
turn them back on:

```sh
ownlab volume create podmandata --size 20GiB
ownlab run -d --name podman --cpus 2 --memory 2GiB \
  --nested-containers \
  --expose-socket podman=/run/podman/podman.sock \
  --volume podmandata:/var/lib/containers \
  --egress 0.0.0.0/0:443 \
  quay.io/podman/stable -- sh -c 'mkdir -p /run/podman &&
    printf "[containers]\nnetns=\"bridge\"\nipcns=\"shareable\"\nutsns=\"private\"\ncgroupns=\"private\"\ncgroups=\"enabled\"\n" \
      > /etc/containers/containers.conf.d/99-ownlab.conf &&
    exec podman system service --time=0 unix:///run/podman/podman.sock'

ownlab podman run --rm -p 9090:80 docker.io/library/nginx:alpine
ownlab podman compose up -d        # runs docker-compose against Podman
```

Without systemd in the guest, Podman doesn't schedule healthchecks, so
compose services that wait for `condition: service_healthy` wait forever;
use Docker for such stacks.

- `nested_containers = true` loads the bridge, veth, netfilter (nftables,
  iptables-nft, NAT, conntrack, ipset), and FUSE modules container engines
  need; the
  guest kernel must provide them (the default kernel and stock distribution
  kernels do). Every
  guest also gets the cgroup v2 hierarchy at `/sys/fs/cgroup`.
- `[[workload.sockets]]` (`--expose-socket NAME=/guest/path`) forwards a guest
  Unix socket to `$XDG_RUNTIME_DIR/ownlab/sockets/<project>/<workload>/<NAME>.sock`
  (mode 0600 in a 0700 directory) while the instance runs. `ownlab socket
  <workload> <NAME>` prints the path. The socket gives root inside the VM,
  not on the host.
- Keep `/var/lib/docker` on a volume: images and named volumes survive
  restarts, and the engine needs a real filesystem rather than the overlay
  root.
- Ports published by compose bind inside the VM; publish them from the
  workload as well (`--port`). Bind mounts refer to paths inside the VM, so
  use named volumes or `COPY` files into images.
- Nested containers reach the metadata service and S3 through the VM's
  address, so they all act as the engine's workload: its secrets, bucket
  grants, and identity. Grant it only what every container may have.

## Networking and DNS

Each project has one network and one policy. Instances are dual-stack:

- **IPv6** for everything inside: instances reach each other, internal
  names resolve (AAAA records only), and the tailnet reaches them over IPv6.
  Each project gets a /64 of the host's prefix, a random unique local /48
  (`fdxx:xxxx:xxxx::/48`) chosen on first start and kept, or `ipv6_prefix`
  in `config.toml`. Prefixes like that practically never collide, and the
  tailnet routes the whole prefix, so there's nothing to configure per
  project.
- **IPv4** for the internet (and the metadata, DNS, and S3 services): a
  private address from a pool the host keeps to itself.
- **IPv6 to the internet** too, while the host has an IPv6 route out
  (checked every minute). Then internet names resolve to AAAA records as
  well, and `internet:` rules cover IPv6 (hostnames, `*:port`, and ranges
  such as `[2606:4700::/32]:443`). Without it, internet names resolve to A
  records only, so nothing tries IPv6 first and fails.

Software that only listens on IPv4 (`0.0.0.0`) can't be reached by other
instances or the tailnet: listen on `::` (which takes IPv4 too). Nothing may
talk to anything until a line of the policy says so:

```text
# workloads and databases, by name; TCP unless written /udp
api -> db:5432
web -> api                                # any port
{web, api} <-> {web, api}                 # both ways, among all of them
* -> metrics:9100                         # * is every workload and database

# the internet: host, *.domain, cidr, or *:port for any public address
api -> internet: api.stripe.com:443, *.amazonaws.com:443

# buckets: read (the default), write, or read-write
api -> bucket:uploads (read-write)
```

Set it with `policy = """..."""` in the manifest, `ownlab policy edit` (in
`$EDITOR`, checked before it is saved), `ownlab policy set FILE`, or one line
at a time with `ownlab policy allow 'api -> db:5432'` and `ownlab policy deny`
(by rule or line number). The web console's Policy page shows it as a graph
beside the text: draw a connection and a line is added; edit the text and the
graph follows. Changes apply to running instances at once: removing a rule also
cuts the connections it allowed. A workload or bucket a rule names can't be
deleted until the rule is removed.

- **Egress**: Hostname rules (including wildcards such as
  `*.amazonaws.com:443`) are learned dynamically from DNS answers for their
  TTL; answers pointing at private or other non-public addresses are ignored
  (see below). Workloads with no internet rule have external DNS queries
  refused. Denied traffic is refused (TCP reset or ICMP), so clients fail fast.
- **Private destinations**: `*:port` and ranges such as `0.0.0.0/0:port` mean
  the public internet. They never include private, shared (tailnet, carrier
  NAT), loopback, link-local, or other non-public ranges, so a workload can't
  reach the host's LAN or tailnet by accident. To allow one, name a range
  inside it, e.g. `192.168.1.0/24:5432` or `100.64.0.0/10:443`. For IPv6,
  unique local (`fc00::/7`), link-local, and other non-public ranges are
  excluded the same way. The host's
  own addresses and its tailscaled's `100.100.100.100` are never reachable.
- **Published ports**: TCP only. Host ports bind to `127.0.0.1` by default
  unless `bind` is set in `config.toml` or on the port mapping. Ports below
  `net.ipv4.ip_unprivileged_port_start` (usually 1024) and ports another
  project publishes are refused; a port the host can't bind
  (already in use) is reported by `ownlab ls` and `ownlab events`, and
  retried every 30 seconds.
- **Sleeping workloads**: see [below](#sleeping-workloads).
- **Internal DNS**: Every instance resolves names under `ownlab.internal`:
  - `<workload>.<project>.ownlab.internal`, for its own project, or just
    `<workload>`. It is the same name as on the tailnet.
  - `<instance>.<workload>.<project>.ownlab.internal`
  - `metadata.ownlab.internal` (`169.254.169.254`)
  - `s3.ownlab.internal` and `<bucket>.s3.ownlab.internal` (`169.254.169.253`)

### Sleeping workloads

A workload that is only used now and then can give its memory back in between:

```toml
[[workload]]
name = "wiki"
kind = "container"
image = "ghcr.io/example/wiki:latest"
ports = [{ host = 8080, guest = 80 }]
idle = "10m"                          # or: ownlab run --idle 10m ...
```

Once it has had no open connections for that long, its instances are stopped,
and `ownlab ls` shows it as `asleep`. The next connection starts it again, and
waits for it for up to a minute.

- It is **stopped and booted**, not paused: what it had in memory or wrote outside
  its volumes is gone (a VM keeps its disk).
- It wakes with the **image** it had, without asking an outside registry for a newer one.
- Connections to its **published ports** and its **Tailscale Service** wake it and
  keep it awake, and so do `ownlab exec`, `ownlab console`, and `ownlab start`.
  It needs a port or a Service. A connection that stays open without traffic
  keeps it awake, too, and anything that connects wakes it, such as a health check.
- Connections **from other workloads** don't pass through ownlab, so a workload that
  the policy lets others connect to can't have `idle`, nor can one with `sockets`,
  or a job.
- Connections over the **tailnet straight to its instances** (by their name or
  address) neither wake it nor keep it awake: use a Tailscale Service.
- After a restart of the daemon, and when it is changed, it starts, and sleeps when
  nobody uses it.

### Tailscale

When `[tailscale] enabled = true` is set in `config.toml`, the daemon runs an
isolated `tailscaled` inside its namespace and advertises one route: the
host's IPv6 prefix, which covers every project's instances, now and later.
Approve it once (or with `autoApprovers`). Check status or retrieve the
interactive login URL with:

```sh
ownlab tailnet status
```

The tailnet policy then decides who connects to which workload, by name. Nothing
is reachable until it says so:

```json
"grants": [
  { "src": ["group:dev"], "dst": ["fd12:3456:789a::/48"], "ip": ["*"] },
  { "src": ["group:dev"], "dst": ["tag:ownlab"],
    "app": { "github.com/cedws/ownlab": [
      { "dst": ["shop/api"], "ip": ["tcp:8080"] }
    ] } }
]
```

The first grant lets devices send packets to the prefix, which on its own opens
nothing. ownlab enforces the second: it holds each new connection while it looks
up who it is from. Access that is taken away ends within 30 seconds, for open
connections too.

- `dst` lists workloads and databases as `project/workload`. Either part may end
  in `*` (`shop/web-*`, `shop/*`), and `*` is all of them.
- `ip` lists ports as Tailscale writes them: `tcp:443`, `udp:8000-8100`, `tcp:*`,
  `443` (TCP and UDP), or `*`. Only TCP and UDP reach workloads.
- `hosts` (optional) limits an entry to some ownlab nodes, by their names on the
  tailnet.

An entry with a mistake in it is ignored, and logged.

Pointing split DNS for `ownlab.internal` at the node's Tailscale IP resolves
`<workload>.<project>.ownlab.internal`, for the workloads the device asking may
connect to.

#### Reaching the tailnet from workloads

Workloads can connect to devices on the tailnet without being nodes themselves.
Let the ownlab node reach the device, and say in the node's attributes which
workloads may use that:

```json
"grants": [
  { "src": ["tag:ownlab"], "dst": ["tag:nas"], "ip": ["tcp:445"] }
],
"nodeAttrs": [
  { "target": ["tag:ownlab"],
    "app": { "github.com/cedws/ownlab": [
      { "src": ["shop/worker"], "dst": ["tag:nas"], "ip": ["tcp:445"] }
    ] } }
]
```

Here `src` lists workloads, and `dst` devices: by tag, or by machine name (which
may end in `*`). Users and groups don't work there, as the node isn't told who is
in them. The workload connects to the device's full name, `nas.<tailnet>.ts.net`,
which resolves only for workloads that may reach it. The device sees the
connection coming from the ownlab node, so its own grants can't tell workloads
apart.

#### Tailscale Services

A workload can also be served as a
[Tailscale Service](https://tailscale.com/docs/features/tailscale-services),
which has its own name and address on the tailnet, and HTTPS with a certificate:

```toml
[[workload]]
name = "grafana"
kind = "container"
image = "grafana/grafana"

[workload.service]
name = "grafana"                     # svc:grafana
# type:port[:workload-port]; type is https, http, or tcp
endpoints = ["https:443:3000"]
```

tailscaled serves `https://grafana.<tailnet>.ts.net` with the Service's
certificate and proxies each connection to one of the workload's running
instances. TCP endpoints (`"tcp:22"`) pass connections through unchanged. A Service is
reached through tailscaled rather than the subnet route, so it needs no entry
naming the workload; one for the same ports would be a way around the Service's
grants.

One-time setup in the tailnet:

1. Give the node ACL tags (`tags` under `[tailscale]`): only tagged nodes can
   host Services.
2. Define the Service in the admin console (Services → Define a Service) with
   the same name and ports. ownlab doesn't create Services.
3. Approve the node as a host of it, or auto-approve it in the policy file:
   ```json
   "autoApprovers": { "services": { "svc:grafana": ["tag:ownlab"] } }
   ```
4. Grant access to it:
   ```json
   "grants": [{ "src": ["group:ops"], "dst": ["svc:grafana"], "ip": ["443"] }]
   ```

HTTPS endpoints also need HTTPS certificates enabled for the tailnet (under
DNS in the admin console). `ownlab tailnet status` shows each Service's state
and what it's waiting for. Clients need Tailscale 1.94.1 or later to reach
Services without accepting routes.

**Who is connecting**: HTTP and HTTPS endpoints add `Tailscale-User-Login`,
`Tailscale-User-Name`, and `Tailscale-User-Profile-Pic` headers to requests
from users' devices (not from tagged devices), so a web app can sign users in
by trusting them; anything else that reaches the workload could set those
headers too. With `app_caps`, tailscaled also passes on the named
app capabilities (the `app` field of [grants](https://tailscale.com/docs/reference/syntax/grants))
the client has, as JSON in a `Tailscale-App-Capabilities` header:

```toml
[workload.service]
name = "grafana"
endpoints = ["https:443:3000"]
app_caps = ["example.com/cap/grafana"]
```

```json
{ "src": ["group:ops"], "dst": ["tag:ownlab"],
  "app": { "example.com/cap/grafana": [{ "role": "admin" }] } }
```

tailscaled (as of 1.104) looks up app capabilities toward the node itself, so
grant them with the node's tag as `dst`, not the Service.

## Metadata Service and Object Storage

Every instance can reach the metadata service at `http://169.254.169.254`
(also exported to containers as `OWNLAB_METADATA_URL`, alongside
`OWNLAB_PROJECT`, `OWNLAB_WORKLOAD`, and `OWNLAB_INSTANCE`).

Requests require a short-lived session token (blocking simple GET-based SSRF):

```sh
TOKEN=$(curl -sS -X PUT -H 'X-Ownlab-Session-TTL: 300' \
  http://169.254.169.254/v1/session)

curl -sS -H "X-Ownlab-Session: $TOKEN" http://169.254.169.254/v1/instance
curl -sS -H "X-Ownlab-Session: $TOKEN" http://169.254.169.254/v1/user-data
curl -sS -H "X-Ownlab-Session: $TOKEN" http://169.254.169.254/v1/secrets/pg-pass
curl -sS -H "X-Ownlab-Session: $TOKEN" \
  http://169.254.169.254/v1/buckets/uploads/credentials
curl -sS -H "X-Ownlab-Session: $TOKEN" \
  'http://169.254.169.254/v1/identity/token?audience=my-service'
```

OIDC discovery documents are served without a session at
`/.well-known/openid-configuration` and `/.well-known/jwks.json`.

### S3 buckets

Create buckets and give workloads access in the policy (`read`, `write`, or
`read-write`):

```sh
ownlab bucket create uploads
ownlab policy allow 'api -> bucket:uploads (read-write)'
```

Workloads reach S3 at `http://s3.ownlab.internal` (or
`http://<bucket>.s3.ownlab.internal`) with temporary, instance-bound SigV4
credentials from the metadata service.

For operators, S3 is served on the tailnet only, never on the host:
`https://<node>.<tailnet>.ts.net:9000` (`s3_port`), with the node's
certificate. Export admin credentials for standard S3 clients such as the AWS
CLI (which uses path-style requests for a custom endpoint):

```sh
eval "$(ownlab bucket credentials)"
aws s3 ls s3://shop.uploads
```

Admin credentials address buckets as `<project>.<bucket>`, or `<bucket>` in the
`default` project.

Conditional writes (`If-None-Match: *` and `If-Match`) work as on AWS.
Multipart uploads that aren't completed within a week are dropped. Uploads, to
buckets and to the registry, are refused while the host's disk has less than
5 % (at most 5 GiB) free, so they can't fill it for everything else.

## Databases

A `[[database]]` is a managed Postgres server: ownlab runs it in a microVM of
its own, on a volume of its own, with a password it generates and keeps.
Workloads the policy lets in (`api -> app-db:5432`, or `ownlab db create
--client api`) connect to it at `<name>.<project>.ownlab.internal:5432`. Its URL,
password included, is in the secret `<name>-url`, and the password alone in
`<name>-password`:

```toml
[[database]]
name    = "app-db"
memory  = "2GiB"
storage = "20GiB"                  # the data volume; can grow, not shrink
# image = "cgr.dev/chainguard/postgres:latest"  # the default
# user = "postgres"                # the superuser; fixed once created
# database = "app_db"              # created at first start; fixed once created

  [database.config]                # server settings: `postgres -c name=value`
  max_connections = 200
  shared_buffers  = "512MB"

  [database.env]                   # the server's environment, as for workloads
  TZ = "Europe/Amsterdam"

  [database.backup]
  schedule = "0 3 * * *"           # cron; `timezone` as for jobs
  keep     = 7                     # scheduled backups kept (default 7)

[[workload]]
name = "app"
# ...
  [workload.env]
  DATABASE_URL = { secret = "app-db-url" }
```

**TimescaleDB.** `engine = "timescaledb"` (`ownlab db create --engine
timescaledb`) runs Postgres with the TimescaleDB extension, from Timescale's
`docker.io/timescale/timescaledb:latest-pg18` image: TimescaleDB follows
Postgres releases with a lag, so it is Postgres 18 where the default engine is
19. The extension is preloaded and created in the initial database, the
image's first-start tuner is told the VM's memory and CPUs, and its telemetry
is off (`timescaledb.telemetry_level` in `config` turns it on). Backups and
restores handle hypertables, compressed chunks, and policies, restoring in
TimescaleDB's restore mode. The engine is fixed once created. A restore
refuses, before touching anything, a backup it can't load: TimescaleDB data
into a plain Postgres database, or a backup from a newer Postgres major
version than the database runs.

The image can be any one built like the official `postgres` image (its
entrypoint reads `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, and
`PGDATA`), such as `docker.io/library/postgres:18`. Only workloads and the
tailnet can reach it, as their policies allow (`shop/app-db` on `tcp:5432` in the
[tailnet's](#tailscale), at the same address with split DNS for
`ownlab.internal`), and it is never published on the host. The
database's server is an
ordinary workload of its name (`ownlab logs app-db`, `ownlab stop app-db`), and
its volume and secrets are listed with the others, marked as the database's:
they change with the database, never by hand. Examples:
[`examples/database.toml`](examples/database.toml).

```sh
ownlab db create app-db --memory 2GiB -c shared_buffers=512MB \
  --backup-schedule '0 3 * * *'
ownlab db ls
ownlab db show app-db
ownlab db credentials app-db          # the URL (`--env` for PG* variables)
ownlab db psql app-db                 # psql in the server, as its superuser
ownlab db stats app-db                # activity, sizes, tables, top queries
ownlab db rm app-db                   # its data goes to the trash as a volume
```

**Stats.** The daemon signs in over the network, as the superuser, and reads
Postgres' own statistics views: nothing runs in the container for it. Every 10
seconds it samples transactions, rows read and written, cache hits, WAL,
temporary files, connections, and lock waits, and keeps an hour of them for
the console's charts; it reads per-database sizes, client sessions and their
queries, the largest tables (dead rows, scans, last vacuum), and settings
when asked. The costliest statements come from `pg_stat_statements`, which
ownlab preloads (`query_stats = false` turns that off); its own queries,
backups, and restores are kept out of them.

**Backups** are logical: `pg_dumpall --globals-only` for roles, and `pg_dump`
(custom format, compressed) for each database, each a consistent snapshot
taken while the server keeps serving. The server's own tools run in its
microVM through the guest agent and stream to `backups/<project>/<id>/` in
the data directory, so a dump always matches the server. A dump, unlike a
disk snapshot, restores into any newer Postgres too: restoring is the way to
move to a new major version or image.

```sh
ownlab db backup create app-db        # now, while it runs
ownlab db backup ls [app-db]
ownlab db backup download <id>        # a tar of globals.sql and pg_dump files
ownlab db backup rm <id>
ownlab db restore app-db <id>         # from any database of the project
```

A restore replaces all of the database's data. It backs up the current data
first (`--no-backup` skips that), cuts the database off from its clients,
moves its volume to the trash, starts the server on a new volume, then loads
the roles with `psql` and each database with `pg_restore --create`. If that
fails, or the daemon stops meanwhile, the previous data is put back before
clients can connect again. The superuser's password stays the database's.
Deleted databases' backups are kept until deleted.

## Web console

With `[tailscale]` enabled, the daemon serves a web console: an overview of
the host, every project's workloads (live state, metrics, logs, a shell in a
container or a VM's serial console, job runs), the policy (a graph and its
text, side by side), volumes, buckets, secrets, the trash, the project's manifest (edit,
diff, and apply it as TOML), the registry, the tailnet, the event log, and
ownlab's own log. It updates live from the daemon's event stream.

Everything a manifest can say about a workload, database, volume, or bucket
can be edited in a form, except its name and kind. Edits change what the
daemon has, and so the project's manifest as the console and `ownlab export`
give it, but not a manifest file of your own: applying that again undoes
them, unless you update it first.

1. **Joining the tailnet.** Until the node is on a tailnet, the setup page at
   `http://<host>:8090` (on every interface, `setup_port` and `setup_bind`)
   shows the Tailscale login link and its QR code, and nothing else. Once the
   node has joined, it only links to the console. Anyone who can reach it
   before then can log the node in to *their* tailnet, so set
   `auth_key_file` (or `setup_port = 0` and `ownlab tailnet status`) on
   untrusted networks.
2. **Opening the console.** It is served at `https://<node>.<tailnet>.ts.net`
   (`tailnet_port`) by tailscaled, with the node's certificate (enable HTTPS
   certificates for the tailnet), so only devices on the tailnet reach it and
   your tailnet policy decides which.
3. **Signing in.** The first visitor registers a passkey, which signs them in;
   from then on, signing in takes a registered passkey. More can be added (and
   removed) under User settings (your name, at the bottom of the sidebar)
   while signed in. Lost them all? `ownlab web reset`
   on the host removes every passkey, so the next visitor registers one again.

Sessions last 12 hours and end when the daemon restarts or their passkey is
removed. The console only answers for its own name and refuses state-changing
requests from other origins. With the registry on the same port, the registry keeps `/v2/`.

## Using ownlab from another machine

On the daemon's own machine the CLI needs no sign-in: it uses the daemon's
socket, which only its user can open. From any other machine on the tailnet,
sign in at the web console's address:

```sh
ownlab login ownlab.tail1234.ts.net             # opens a browser to approve it
ownlab login ownlab.tail1234.ts.net --device    # shows a code to enter elsewhere
```

Without a browser (over SSH, or with no display) it shows a code by itself:
open the page it names on any machine, sign in with your passkey, and enter
it. Approve only what you started yourself.

Commands then go to that host. `ownlab host` lists the hosts and
`ownlab host NAME` (or `local`) switches; `--host NAME` or `$OWNLAB_HOST`
choose one for a single command. What needs the machine itself, such as
`ownlab docker` and `ownlab socket`, still works only there.

A client gets one of three levels, asked for at sign-in, and whoever approves
it can give less:

| Access | Asked for with | Allows |
|---|---|---|
| read | `--read-only` | Seeing everything but credentials and backups' contents |
| write | (default) | Changing projects and what is in them, and getting into workloads and databases |
| admin | `--admin` | Also changing the daemon's settings, S3 and registry credentials, and who has access |

`--only shop,blog` limits read or write access to those projects, and hides
what belongs to the host. Except with admin access, a VM can't be made from a
disk image that is a file on the host.

User settings in the console lists the clients with access and ends it, as do
`ownlab logout`, removing the passkey that approved it, and `ownlab web
reset`. A client unused for 90 days has to sign in again. Its tokens are in
`~/.config/ownlab/hosts.json`, readable only by its user.

Sign-in is OAuth 2: the authorization code flow with PKCE, and the device
flow (`/.well-known/oauth-authorization-server` has the endpoints). The API is
under `/api` and takes the access token as a bearer token.
[`openapi.json`](openapi.json) describes it, and so does the daemon at
`/v1/openapi.json`.

## OCI registry

With `[registry] enabled = true`, the daemon runs an OCI registry
(distribution API: push and pull, chunked and cross-repository uploads,
multi-platform images). It is reachable:

- on the host at `localhost:5000` (`port`, `bind`), which Docker and Podman
  allow without TLS;
- on the tailnet at `https://<node>.<tailnet>.ts.net` when `[tailscale]` is
  enabled, through tailscaled's serve with the node's certificate (the tailnet
  needs HTTPS certificates enabled under DNS in the admin console;
  `ownlab registry status` says if it isn't);
- never from instances.

Clients log in with a token (any user name); only a hash is stored:

```sh
ownlab registry token create ci --push --repo 'team/*' --expires 90d
#   prints the token once: store it as a CI secret
echo "$TOKEN" | docker login ownlab.tail1234.ts.net -u ci --password-stdin
docker push ownlab.tail1234.ts.net/team/api:1.4.0
```

Tokens pull only unless `--push`, cover every repository unless limited with
`--repo` (a name, `prefix/*`, or `*`), and are listed and revoked with
`ownlab registry token ls` / `rm`. `anonymous_pull = true` lets anyone who
can reach it pull.

Workloads run images from the registry when their image names it, as
`registry.ownlab.internal/REPO:TAG` or by any of its endpoints. The image is
built from the stored layers directly, and a moved tag takes effect on the
next start:

```sh
ownlab run -d --name api registry.ownlab.internal/team/api:1.4.0
```

`ownlab registry ls` lists repositories and tags, `ownlab registry rm
REPO:TAG` deletes a tag (`REPO@sha256:...` deletes an image and its tags),
and `ownlab registry gc` deletes layers nothing refers to any more (keeping
those pushed in the last hour, so a push in progress is safe). An upload nothing
was sent to for a day is dropped.

## Observability and Jobs

- `ownlab info` — show daemon version, data directory, OIDC issuer, and S3
  endpoint.
- `ownlab top` — live CPU, memory, network, and disk rates (`--all`, `--once`,
  `-n <secs>`).
- `ownlab events` — stream lifecycle and desired-state events (`--all`,
  `--no-follow`, `--tail <n>`).
- `ownlab system-log` — ownlab's own log, as opposed to a workload's (`ownlab logs`)
  or what happened to resources (`ownlab events`): `--follow`, `--tail <n>`.
  The console shows it under System log. It is kept in `system.log` in the
  data directory (at most twice 8 MiB), also across restarts, and has what
  `OWNLAB_LOG` lets through, as on stderr. Reading it takes `admin` access,
  as it isn't limited to a project.
- `ownlab job runs <name>` — inspect run history for a scheduled workload
  (`succeeded`, `failed`, `timed-out`, `skipped` by `concurrency = "forbid"`,
  or `cancelled` by `concurrency = "replace"` or `ownlab stop`).
- `ownlab job trigger <name>` — trigger a scheduled workload immediately.

### OpenTelemetry metrics

With `[metrics] otlp_endpoint` (or `OTEL_EXPORTER_OTLP_ENDPOINT`) set, the
daemon pushes metrics over OTLP/HTTP every `interval`. The exporter runs in
the host's network namespace, so a collector on `localhost` works. Every
instance metric carries `ownlab.project`, `ownlab.workload`,
`ownlab.instance`, and `ownlab.workload.kind`; the resource has
`service.name = "ownlab"` and `host.name`.

| Metric | Type | Unit | Notes |
|---|---|---|---|
| `ownlab.instance.cpu.time` | counter | s | Host CPU time of the VMM (all vCPUs) |
| `ownlab.instance.cpu.limit` | gauge | {cpu} | Configured vCPUs |
| `ownlab.instance.memory.usage` | gauge | By | Guest memory in use (VMM RSS) |
| `ownlab.instance.memory.limit` | gauge | By | Configured memory |
| `ownlab.instance.network.io` | counter | By | `network.io.direction` = `receive`/`transmit` |
| `ownlab.instance.disk.io` | counter | By | `disk.io.direction` = `read`/`write` |
| `ownlab.instance.restarts` | gauge | {restart} | Restarts of the replica slot |
| `ownlab.instances` | gauge | {instance} | Live instances by workload and `ownlab.instance.state` |

## Agent Control (MCP)

The daemon can serve the [Model Context Protocol](https://modelcontextprotocol.io),
so that AI agents can manage what runs on ownlab. It is off by default: turn it
on under Settings in the web console, or in `config.toml`, and restart.

```toml
[mcp]
enabled = true
```

It is part of the web console, at `/mcp`, so it needs `[tailscale]` and agents
have to be on the tailnet. For Claude Code:

```sh
claude mcp add --transport http ownlab https://ownlab.tail1234.ts.net/mcp
claude mcp login ownlab
```

That opens the console, where you approve it with your passkey and choose what
it may do: read or write, in every project or only some. Without a browser,
`claude mcp login --no-browser` prints the address to open elsewhere, and takes
the address you end up at in return.

The daemon enforces what you approved and only offers the tools that allows.
Agents appear under User settings, where you can end their access. Their tokens work
for MCP only, not for the rest of the API.

An agent's client has to speak MCP over HTTP and identify itself with a Client
ID Metadata Document, which the daemon fetches from the client's public site
when you approve it. Dynamic client registration isn't supported, and neither
are agents that connect from outside the tailnet, such as claude.ai on the web.

The tools cover the whole API but the daemon's settings and its own log: workloads (with
`exec`, `logs`, and a VM's `console`), jobs, the policy, databases and their
backups, volumes, buckets, secrets, snapshots, the trash, events, the registry, and
manifests (`export`, `diff`, `apply`). `apply` doesn't read the files and
environment variables a manifest names for its secrets, as they would be the
daemon's: new secrets are passed along with it. Tools say whether they only
read or are destructive, so clients that ask before destructive actions can do
so.

## Development

Common tasks are defined in `justfile`:

```sh
just check   # formatting, clippy (-D warnings), and tests
just build   # release build
just openapi # openapi.json and the console's types, after changing the API
just prove   # the proofs, and the test vectors made from their model
just verify  # the proofs about the Rust code itself
```

What keeps projects apart (policies, the firewall ruleset, addresses) is modelled
and proven in Lean; see [proofs](proofs/README.md) for what that covers.
