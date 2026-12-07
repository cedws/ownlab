# ownlab

**A cloud in a box.** One binary that runs containers, virtual machines, and
object storage buckets on a single Linux host, built on
[cloud-hypervisor](https://www.cloudhypervisor.org/).

ownlab takes its ideas from [Incus](https://linuxcontainers.org/incus/) (one
daemon that manages instances, networks, and storage) and
[Fly.io](https://fly.io/) (every OCI image runs in its own microVM; workloads
get identity, metadata, and secrets from the platform). It is secure by
default: nothing talks to anything unless you say so.

> **Status: alpha.** Everything described here works on a single host:
> containers, VMs, networks and policy, volumes, buckets, metadata and
> identity, jobs, and declarative apply. See [limitations](#limitations)
> for what is missing. Expect breaking changes.

---

## Features

- **Containers as microVMs.** Any OCI image (`docker.io/library/nginx`,
  `ghcr.io/you/app`) boots in its own lightweight cloud-hypervisor VM with a
  shared minimal kernel. You get container ergonomics with hardware
  isolation.
- **Full VMs.** Boot cloud images (raw or qcow2) with cloud-init, on the same
  networks and with the same policies as containers.
- **Buckets.** A built-in S3-compatible object store. Workloads can reach a
  bucket only after you grant access, and they get short-lived, scoped
  credentials from the metadata service.
- **Deny-by-default networking.** Private networks, explicit allow rules
  between workloads, an egress allowlist for the internet, and explicit port
  publishing for ingress.
- **Metadata service and workload identity.** An IMDS-style endpoint at
  `169.254.169.254` serves instance metadata, secrets, bucket credentials,
  and signed JWTs (OIDC-compatible) that prove a workload's identity to
  other systems.
- **Ephemeral and persistent storage.** Each instance gets a scratch disk
  that disappears with it. Persistent volumes outlive workloads and can be
  reattached.
- **Scheduled workloads.** Cron-style jobs that run to completion, with run
  history and concurrency policies.
- **Declarative and imperative.** Run things by hand with `ownlab run`, or
  describe a whole project in `ownlab.toml` and `ownlab apply` it. Both use the
  same API and resource model.
- **Tailscale.** Optionally joins your tailnet as a subnet router, so
  workloads you expose are reachable from your devices by name.
- **Observability.** `ownlab top` for live CPU, memory, network, and disk
  usage per instance; `ownlab events` for a stream of lifecycle events.
- **Rootless.** ownlab runs as a normal user. The only privilege it needs is
  access to `/dev/kvm`.
- **Single binary.** The daemon, CLI, and guest init are one Rust
  executable.

---

## Concepts

| Concept      | What it is |
|--------------|------------|
| **Project**  | A namespace that groups resources. `ownlab apply` reconciles one project at a time. The default project is `default`. |
| **Workload** | Something that runs, with `kind = "container"` (an OCI image in a microVM) or `kind = "vm"` (a full VM from a disk image). A workload has one or more **instances**. |
| **Network**  | An isolated subnet with its own DNS zone and policy. A workload can join several networks; one that lists none joins the project's `default` network. |
| **Volume**   | A persistent block device whose lifecycle is independent of any workload. |
| **Bucket**   | An S3-compatible object container. |
| **Grant**    | An explicit permission, for example "workload `api` may read and write bucket `uploads`" or "workload `api` may reach `db:5432`". Without a grant, access is denied. |
| **Secret**   | A named value, given to workloads as environment variables or through the metadata service. It is never written into images or manifests. |
| **Identity** | Every instance has the identity `project/workload/instance`, which ownlab can prove with a signed JWT. |

---

## Quick start

```sh
# Start the daemon (as your normal user; needs /dev/kvm)
ownlab daemon &

# Run a container. It has no network access at all unless you allow it.
ownlab run --name hello docker.io/library/alpine -- echo "hi from a microVM"

# Create a private network and run two workloads on it
ownlab network create backend --subnet 10.80.0.0/24
ownlab run --name db  --network backend --volume pgdata:/var/lib/postgresql/data \
         --env POSTGRES_PASSWORD@secret=pg-pass docker.io/library/postgres:17
ownlab run --name api --network backend --port 8080:80 ghcr.io/example/api:latest

# Let api talk to db on 5432 (and only that)
ownlab network allow backend --from api --to db --port 5432/tcp

# Let api reach one external host over HTTPS
ownlab workload egress api --allow api.stripe.com:443

# A bucket that only api can use
ownlab bucket create uploads
ownlab bucket grant uploads --workload api --access read-write

# A full VM
ownlab vm create builder --image https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2 \
         --cpus 4 --memory 8GiB --disk 40GiB --network backend --ssh-key ~/.ssh/id_ed25519.pub \
         --user-data cloud-config.yaml

# Inspect
ownlab ls
ownlab logs api -f
ownlab exec api -- sh
ownlab console builder
ownlab top              # live resource usage
ownlab events           # lifecycle events as they happen
```

---

## Declarative configuration

Describe a project in TOML and apply it. ownlab computes a diff, shows it, and
reconciles. `--prune` deletes resources in the project that the file no
longer mentions.

```toml
# ownlab.toml  (also in examples/ownlab.toml)
project = "shop"

[[network]]
name   = "backend"
subnet = "10.80.0.0/24"

[[volume]]
name = "pgdata"
size = "20GiB"

[[bucket]]
name = "uploads"

[[secret]]
name = "pg-pass"
from_env = "SHOP_PG_PASSWORD"     # read from the environment of `ownlab apply`

# --- Database: reachable only by workloads that have an allow rule to it ---
[[workload]]
name     = "db"
kind     = "container"
image    = "docker.io/library/postgres:17"
cpus     = 2
memory   = "2GiB"
networks = ["backend"]
restart  = "always"

  [workload.env]
  POSTGRES_PASSWORD = { secret = "pg-pass" }

  [[workload.mounts]]
  volume = "pgdata"
  path   = "/var/lib/postgresql/data"

# --- API: published on host port 8080, may call db and Stripe ---
[[workload]]
name     = "api"
kind     = "container"
image    = "ghcr.io/example/api:latest"
replicas = 1
networks = ["backend"]
egress   = ["api.stripe.com:443"]

  [[workload.ports]]
  host     = 8080
  guest    = 80
  protocol = "tcp"

  [[workload.allow]]          # api -> db:5432
  to   = "db"
  port = "5432/tcp"

  [[workload.buckets]]
  bucket = "uploads"
  access = "read-write"

  [workload.scratch]
  size = "4GiB"               # ephemeral, destroyed with the instance

# --- Nightly job: runs to completion at 03:00 ---
[[workload]]
name        = "nightly-report"
kind        = "container"
image       = "ghcr.io/example/report:latest"
schedule    = "0 3 * * *"
timezone    = "Europe/Amsterdam"
concurrency = "forbid"        # skip a run while the previous one is still going
timeout     = "30m"
networks    = ["backend"]

  [[workload.allow]]
  to   = "db"
  port = "5432/tcp"

  [[workload.buckets]]
  bucket = "uploads"
  access = "read"
```

```sh
ownlab diff  -f ownlab.toml           # show what would change
ownlab apply -f ownlab.toml           # converge
ownlab apply -f ownlab.toml --prune   # converge and delete anything not in the file
```

Changes you make imperatively are visible to `ownlab diff`. You can start
imperatively, run `ownlab -p shop export > ownlab.toml`, and switch to declarative
from then on.

---

## Networking and security model

**Everything is denied by default.** Each permission below has to be granted
explicitly.

| Traffic                               | Default | How to allow |
|---------------------------------------|---------|--------------|
| Workload → internet                   | ❌ deny | `egress = ["host:port", "cidr:port"]` |
| Internet / host → workload            | ❌ deny | `ports = [...]` (published through the host) |
| Tailnet → workload                    | ❌ deny | `tailnet = ["80/tcp"]` (with [Tailscale](#tailscale) enabled) |
| Workload → workload, same network     | ❌ deny | `allow` rules, or `policy = "open"` on the network |
| Workload → workload, different network| ❌ deny | Both must share a network, plus an `allow` rule |
| Workload → bucket                     | ❌ deny | `buckets = [{ bucket, access }]` grant |
| Workload → metadata service           | ✅ allow (own data only) | n/a |
| Workload → ownlab DNS                   | ✅ allow | n/a |

How it works:

- The daemon runs in **its own user, network, and mount namespace**. TAP
  devices and nftables rules all live inside that namespace, so the host
  network is never touched and no root is needed.
- Networking is **routed, not bridged**. Each instance gets one TAP device
  per network with a **pinned IP and MAC**. The network's gateway address
  sits on every TAP (with proxy ARP), and each instance has a host route.
  There is no shared layer 2 between instances, so every packet between
  them passes the firewall. Spoofed source addresses are dropped, so the
  source address always identifies the instance.
- The namespace's only way out is [`pasta`](https://passt.top/), and the
  firewall forwards only flows the policy permits. Published ports are
  accepted by a small proxy in the host namespace (part of the daemon) and
  handed to the instance through a unix socket.
- Instances use the gateway as their DNS server. ownlab answers
  `*.ownlab.internal` itself. Other names are forwarded upstream only for
  workloads that have egress rules; everyone else gets `REFUSED`, so DNS
  can't be used as an exfiltration channel. Hostname egress rules are
  enforced by pinning the addresses from those answers into the firewall
  for the record's TTL.
- Workloads resolve each other as `<workload>.<network>.ownlab.internal`
  (all instances) or `<instance>.<workload>.<network>.ownlab.internal`.
  A name resolving does not mean it is reachable: policy still applies.

---

### Tailscale

ownlab can join your [tailnet](https://tailscale.com/) so that workloads are
reachable from your laptop or phone without publishing ports on the host.
Enable it in `config.toml` and restart the daemon:

```toml
[tailscale]
enabled  = true
hostname = "ownlab"                     # node name on the tailnet
# auth_key_file = "/path/to/authkey"  # otherwise `ownlab tailscale` shows a login URL
# login_server  = "https://headscale.example.com"
```

The daemon runs its own `tailscaled` inside its network namespace. It
needs no root and doesn't touch the host's Tailscale node, if there is
one. The node is a **subnet router** for the instance address pool
(`10.80.0.0/12`):

1. Run `ownlab tailscale` and open the login URL. Then approve the
   `10.80.0.0/12` route for the node in the admin console (or with
   [`autoApprovers`](https://tailscale.com/kb/1337/policy-syntax#autoapprovers)).
2. Expose workloads: `ownlab run --tailnet 80/tcp ...`,
   `ownlab workload tailnet api --allow 80/tcp`, or `tailnet = ["80/tcp"]` in
   a manifest. Approving the route exposes nothing by itself; only these
   ports are reachable from the tailnet, and only while an instance runs.
   Tailnet ACLs apply on top.
3. For names, add a split-DNS nameserver in the admin console (DNS → Add
   nameserver → Custom): the node's Tailscale IPv4 address, restricted to
   the domain `ownlab.internal`. ownlab then answers tailnet clients for
   workloads exposed to the tailnet:

   ```sh
   curl http://api.shop.ownlab.internal/              # <workload>.<project>.ownlab.internal
   curl http://api-7f3k2.api.shop.ownlab.internal/    # one instance
   ```

Workloads see the client's real tailnet address (no SNAT). They can't open
connections to the tailnet themselves. The node answers DNS for
`ownlab.internal` only and accepts no other traffic addressed to itself
(apart from ping).

---

## Metadata service and workload identity

Every instance can reach `http://169.254.169.254`. The daemon serves it and
identifies the caller by the TAP device the request arrived on. An instance
can only ever see its own data. Like AWS IMDSv2, requests need a session
token, which blocks SSRF-style abuse:

```sh
TOKEN=$(curl -sX PUT http://169.254.169.254/v1/session -H 'X-Ownlab-Session-TTL: 300')
H="X-Ownlab-Session: $TOKEN"

curl -sH "$H" http://169.254.169.254/v1/instance        # id, name, project, networks, IPs, ...
curl -sH "$H" http://169.254.169.254/v1/user-data       # the workload's user_data (404 if none)
curl -sH "$H" http://169.254.169.254/v1/secrets/pg-pass # only secrets granted to this workload
curl -sH "$H" http://169.254.169.254/v1/buckets/uploads/credentials
curl -sH "$H" "http://169.254.169.254/v1/identity/token?audience=https://vault.example.com"
```

### Identity tokens

`/v1/identity/token` returns a short-lived **ES256-signed JWT**:

```json
{
  "iss": "http://metadata.ownlab.internal",
  "sub": "shop/api/api-7f3k2",
  "aud": "https://vault.example.com",
  "iat": 1765100000,
  "exp": 1765100600,
  "ownlab": {
    "project": "shop",
    "workload": "api",
    "instance": "api-7f3k2",
    "kind": "container",
    "image_digest": "sha256:…"
  }
}
```

The daemon publishes `/.well-known/openid-configuration` and a JWKS document,
so anything that accepts OIDC federation (Vault, cloud IAM workload identity
federation, your own services) can verify tokens without any shared secrets.
Set `issuer` in `config.toml` to the URL where you expose these documents.

### Bucket credentials

The bucket credentials endpoint returns temporary S3 credentials (access key,
secret key, session token, expiry) scoped to the granted buckets and access
level. AWS SDKs can use them directly. The credentials only work from the
instance they were issued to, and grants are checked on every request, so
revoking a grant takes effect immediately. The S3 endpoint
(`http://s3.ownlab.internal`, path-style or `<bucket>.s3.ownlab.internal`) is
reachable only from workloads that hold at least one bucket grant.

From the host, the S3 endpoint is published on `127.0.0.1:9000`.
`ownlab bucket credentials` prints admin credentials as shell exports. Admin
requests name buckets `<project>.<bucket>`, or just `<bucket>` in the
`default` project:

```sh
eval "$(ownlab bucket credentials)"
curl --aws-sigv4 aws:amz:us-east-1:s3 --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
     -T report.csv "$AWS_ENDPOINT_URL/shop.uploads/reports/report.csv"
```

---

### User data

Any workload can carry free-form `user_data` (up to 64 KiB), set with
`--user-data FILE` (`-` reads stdin) or in a manifest:

```toml
[[workload]]
name      = "builder"
kind      = "vm"
image     = "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-arm64.qcow2"
ssh_keys  = ["ssh-ed25519 AAAA..."]
user_data = """
#cloud-config
packages: [build-essential]
runcmd:
  - echo ready > /etc/motd
"""
```

Containers read it from `/v1/user-data`. VMs also receive it as
cloud-init user-data: any format cloud-init understands works
(`#cloud-config`, `#!` scripts, MIME multipart, ...). When `ssh_keys` is
set too, ownlab combines both into a multipart document, and the keys are
added to whatever the user data configures rather than replacing it.

cloud-init applies user data once per instance-id, which ownlab keeps
stable for as long as the VM keeps its disk. Restarts, including daemon
restarts, don't rerun it. Changing the workload's spec (for example its
user data) starts a new instance-id, so cloud-init runs again on the next
boot. A VM also keeps its MAC and IP address across restarts.

## Storage

| Kind | Lifecycle | Backing | Use for |
|------|-----------|---------|---------|
| **Image rootfs** | Shared, read-only, content-addressed | EROFS image built from the OCI layers | The container's filesystem (with an overlay on top) |
| **Scratch** (ephemeral) | Created with the instance, destroyed with it | Sparse file, virtio-blk | Overlay upper dir, `/tmp`, caches |
| **Volume** (persistent) | Independent; survives workload deletion | Sparse raw file, virtio-blk | Databases, state |
| **VM disk** | Belongs to the VM | qcow2/raw, copy-on-write over the base image | Full VMs |
| **Bucket** | Independent | Files on the host, served over S3 | Blobs, artifacts, shared data |

A container's root filesystem is `overlay(erofs image, scratch disk)`.
Writes go to scratch and disappear when the instance is replaced, the same
way they do on Fly.io. Data that must survive goes on a volume or in a
bucket. A volume can be attached to only one running instance at a time.

---

## Observability

```sh
ownlab top            # refreshes every 2s; -a for all projects, --once to print one sample
ownlab events         # follows; -a for all projects, --no-follow, --tail N
```

```
INSTANCE      WORKLOAD  STATE    CPU    VCPUS  MEMORY                 NET IN    NET OUT   DISK READ  DISK WRITE
burner-iewwd  burner    running  98.6%  1      285.0 MiB / 512.0 MiB  -         -         -          -
web-v6xp8     web       running  1.0%   1      283.0 MiB / 512.0 MiB  1.2 KiB/s 3.4 KiB/s -          -
```

CPU is host CPU time used by the instance's VMM (100% = one core), and
memory is guest memory actually in use out of the configured size. Network
and disk rates come from cloud-hypervisor's device counters.

```
2026-12-07 17:33:50Z  default    workload burner created
2026-12-07 17:33:50Z  default    instance burner-iewwd (burner) running
2026-12-07 17:34:03Z  default    instance burner-iewwd (burner) exited: exit code 143
```

Events cover instance state changes (with exit codes and errors), changes
to every resource, and skipped job runs. The daemon keeps the last 1000 in
memory. With `-o json`, both commands print JSON (`events`: one object per
line).

## Scheduled workloads

A workload with a `schedule` is a job. ownlab starts an instance at each
scheduled time, waits for it to exit, records the exit code, duration, and
logs, then destroys the instance.

- `schedule`: a cron expression (seconds field optional) or `@hourly`,
  `@daily`, and similar shortcuts.
- `timezone`: an IANA zone name. Defaults to the host's zone.
- `concurrency`: `allow`, `forbid` (skip the run if the previous one is still
  going), or `replace`.
- `timeout`: kill the run after this duration.
- `history`: how many past runs to keep.

```sh
ownlab job runs nightly-report      # history
ownlab job trigger nightly-report   # run now
```

Long-running workloads use `restart = "never" | "on-failure" | "always"`.

---

## Rootless operation and requirements

ownlab is meant to run as an unprivileged user.

- **Required:** Linux with KVM, read/write access to `/dev/kvm` (usually via
  the `kvm` group), and unprivileged user namespaces enabled.
- **Runtime dependencies:** `cloud-hypervisor`, `pasta` (from passt),
  `mkfs.erofs` (erofs-utils ≥ 1.7), `mkfs.ext4` (e2fsprogs), `ip`
  (iproute2), and `nft` (nftables). For VMs: `qemu-img` and `genisoimage`
  (cdrkit), plus a UEFI firmware for cloud-hypervisor (`CLOUDHV_EFI.fd` on
  arm64, `CLOUDHV.fd` on x86_64).
- **Optional:** `tailscale` and `tailscaled` for [Tailscale](#tailscale).
- **A guest kernel** for containers: an uncompressed kernel image with
  virtio (blk, net, console, PCI) built in. erofs, overlayfs, and virtio
  vsock may be modules; point `kernel_modules` at the matching
  `/lib/modules/<version>` and ownlab packs them into the initramfs. The
  initramfs is built at startup from the `ownlab` binary itself.
- **Why no root?** Each workload is a VM, so file ownership inside images is
  stored in the image itself and never needs host UID mapping. All network
  plumbing happens inside ownlab's own namespace, and the only bridge to the
  host is `pasta`, which runs unprivileged.

State is stored in `$XDG_DATA_HOME/ownlab` (images, volumes, buckets, and the
database), runtime sockets in `$XDG_RUNTIME_DIR/ownlab`, and configuration in
`$XDG_CONFIG_HOME/ownlab/config.toml`:

```toml
kernel         = "/path/to/Image"            # vmlinux on x86_64
kernel_modules = "/lib/modules/6.12.0-guest" # optional
firmware       = "/path/to/CLOUDHV_EFI.fd"   # for kind = "vm"
# issuer = "https://ownlab.example.com"        # OIDC issuer in identity tokens
# s3_port = 9000                             # host port for S3 (0 disables)
# bind = "127.0.0.1"                         # default address for published ports

[tailscale]                                  # optional, see "Tailscale"
# enabled = true

[tools]  # only needed when they aren't on PATH
# cloud_hypervisor = "/opt/cloud-hypervisor"
```

---

## Architecture

```
                 ┌──────────────────────────── ownlab daemon ───────────────────────────┐
  ownlab CLI ──────┤ REST API (unix socket)                                             │
  ownlab apply     │   │                                                                │
                 │   ▼                                                                │
                 │ Store (redb) ◄──► Reconciler ──► Scheduler (cron, restarts)        │
                 │                     │                                              │
                 │   ┌─────────────────┼─────────────────┬──────────────┐             │
                 │   ▼                 ▼                 ▼              ▼             │
                 │ Images (OCI→EROFS) VMM driver     Network         Storage          │
                 │                     │           (routed TAPs,    (volumes,         │
                 │ IMDS + JWT/OIDC     │            nftables, DNS)   scratch)         │
                 │ S3 buckets          │                 │                            │
                 └─────────────────────┼─────────────────┼────────────────────────────┘
                     user+net+mount namespace            │ pasta + port proxy
                                       ▼                 ▼
                          cloud-hypervisor ×N          host / internet
                          ┌────────────────┐
                          │ guest: ownlab    │  (same binary, running as PID 1:
                          │ init + app     │   mounts, overlay, net config, vsock agent)
                          └────────────────┘
```

- `ownlab daemon` is two processes: a **supervisor** in the host namespaces
  (starts the rest, runs `pasta`, accepts connections on published ports)
  and the **daemon proper** inside the private namespaces.
- **One cloud-hypervisor process per instance**, driven through its REST API
  on a per-instance unix socket. Application output goes to the virtio
  console (`ownlab logs`). The guest init reports the exit code on the serial
  console and serves `exec` and graceful stop over **vsock**.
- **The reconciler** compares desired state (from the API or `apply`) with
  actual state (running VMMs, TAPs, firewall rules, disks) and converges
  them. Imperative and declarative requests both just write desired state.

### Workspace layout

```
crates/
  ownlab/          The binary: dispatches to daemon, CLI, or guest-init mode
  ownlab-api/      Resource types, TOML manifest schema, API request/response types
  ownlab-client/   Typed client for the daemon API (unix socket)
  ownlab-cli/      Command-line interface
  ownlab-daemon/   API server, store, reconciler, apply/diff
  ownlab-vmm/      cloud-hypervisor process management and API driver
  ownlab-image/    OCI registry pulls, EROFS image building, image cache
  ownlab-storage/  Persistent volumes and scratch disks
  ownlab-net/      Namespaces, routed TAPs, nftables policy, pasta, IPAM, DNS
  ownlab-imds/     Metadata service, identity tokens, OIDC discovery/JWKS
  ownlab-s3/       S3-compatible bucket store
  ownlab-sched/    Cron schedules, job runs, restart policies
  ownlab-guest/    Guest init (PID 1 inside microVMs) and vsock agent
docs/            Design notes
examples/        Example manifests
```

---

## Roadmap

- [x] **Phase 1:** workspace skeleton, API types, store, CLI ↔ daemon over a unix socket
- [x] **Phase 2:** boot VMs from cloud images through cloud-hypervisor
- [x] **Phase 3:** OCI → EROFS, guest init, containers as microVMs, logs and `exec`
- [x] **Phase 4:** rootless namespace, networks, deny-by-default policy, pasta egress and ports, DNS
- [x] **Phase 5:** persistent volumes and scratch storage
- [x] **Phase 6:** metadata service, identity JWTs, OIDC discovery
- [x] **Phase 7:** S3 buckets and grants
- [x] **Phase 8:** scheduler, cron jobs, restart policies
- [x] **Phase 9:** declarative `apply` / `diff` / `--prune` / `export`

Next: signing key rotation, bucket quotas, UDP port publishing, IPv6,
instances that survive daemon restarts, a remote API (TCP + mTLS), and
fetching a pinned guest kernel automatically.

Later: snapshots and volume backups to buckets, live migration between
hosts, GPU passthrough, a web UI, and multi-host clustering.

### Limitations

- Instances don't survive a daemon restart. On startup the daemon starts
  them again from desired state (VM disks and volumes are kept). Workloads
  that already ran to completion are not rerun.
- Published ports are TCP only. A workload with published ports runs a
  single replica (there is no load balancer yet).
- IPv4 only; guests get no IPv6 connectivity.
- `exec` works for containers. Use `ownlab console` or SSH for VMs.
- `aws-chunked` upload bodies are decoded, but their per-chunk signatures
  are not verified (the request signature is).
- Bucket `quota` is accepted but not enforced yet.

---

## How ownlab compares

|                         | ownlab | Incus | Fly.io |
|-------------------------|------|-------|--------|
| Runs on                 | Your machine | Your machines | Their cloud |
| Containers              | OCI image → microVM | System containers (LXC) | OCI image → microVM |
| VMs                     | cloud-hypervisor | QEMU | n/a |
| Object storage          | Built in, S3 API | Built in (MinIO-based) | Tigris (partner) |
| Default network posture | Deny everything | Open bridge | Private 6PN, open egress |
| Workload identity       | OIDC JWTs from IMDS | n/a | OIDC tokens |
| Rootless                | Yes (KVM access only) | No | n/a |
| Config                  | TOML apply + CLI | CLI / API (+ Terraform) | `fly.toml` + CLI |

---

## Building

```sh
cargo build --release
```

The guest init is the same binary. When the daemon starts, it copies
itself (and the shared libraries it links) into the container initramfs.

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your
option.
