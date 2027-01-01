# What is covered

Every source file, and what is proven about it. `cargo test` fails if one is missing
here.

A model covers the decisions that a file makes, not all of its code: its first lines say
which functions it is about. "Tested" means by `cargo test` only.
A few functions have proofs about the code itself, too: see
[README.md](README.md#the-code-itself).

## With a model

| File | Models |
| --- | --- |
| `ownlab-api/src/auth.rs` | `Web` |
| `ownlab-api/src/guest.rs` | `Clients` (frames) |
| `ownlab-api/src/manifest.rs` | `Mounts`. The other checks refuse one field each, and are tested |
| `ownlab-api/src/name.rs` | `Small` |
| `ownlab-api/src/net.rs` | `PolicyText` |
| `ownlab-api/src/policy.rs` | `Policy`, `PolicyText` |
| `ownlab-api/src/resource.rs` | `Edges` (which changes need new instances, durations). A new field fails the test until the model has it, unless it is left out of the schema |
| `ownlab-api/src/size.rs` | `Small` |
| `ownlab-cli/src/parse.rs` | `Client` (names). The other options are tested |
| `ownlab-cli/src/trash.rs` | `Edges` (what is purged) |
| `ownlab-client/src/hosts.rs` | `Edges` (addresses). The URL parser is a library's. That the file is private is tested |
| `ownlab-client/src/login.rs` | `Client` (through a browser here). The daemon's side is `SignIn` |
| `ownlab-client/src/remote.rs` | `Renewal` |
| `ownlab-daemon/src/api.rs` | `left_nil` (deleting a project). The rest names the routes |
| `ownlab-daemon/src/api/resources.rs` | `Requests`. That a volume which a running instance still has isn't deleted was checked by reading |
| `ownlab-daemon/src/api/routes.rs` | `Web` |
| `ownlab-daemon/src/api/settings.rs` | `Client` |
| `ownlab-daemon/src/api/terminal.rs` | `Follow` (logs), `Relay` (`exec`). A console may miss output, if whoever watches is slow |
| `ownlab-daemon/src/api/workloads.rs` | `Requests`. Starting and stopping is `Reconcile` |
| `ownlab-daemon/src/apply.rs` | `Apply` |
| `ownlab-daemon/src/cloudinit.rs` | `CloudInit` |
| `ownlab-daemon/src/daemon.rs` | `Daemon`, `Published`, `Apply` (disowned instances) |
| `ownlab-daemon/src/databases/backup.rs` | `Upkeep` (which are deleted), `Trash` (undoing a restore). Dumping and loading are PostgreSQL's |
| `ownlab-daemon/src/databases/exec.rs` | `Output` (all is there), `Clients` (frames). That input which can't be read is an error is tested |
| `ownlab-daemon/src/databases/mod.rs` | `Apply` (what a database makes) |
| `ownlab-daemon/src/events.rs` | `Edges` (secrets and workloads, and the others are compared alike). What is said of the trash is tested |
| `ownlab-daemon/src/grow.rs` | `Upkeep` |
| `ownlab-daemon/src/housekeeping.rs` | `Images`. That it is told of all that is in use is tested |
| `ownlab-daemon/src/inner.rs` | `Startup` (what comes before requests and instances, which the compiler checks), `Relay`, `turn_mem`. Which disks are removed at the start, and that ports are tried again, is tested. The rest puts the parts together |
| `ownlab-daemon/src/instance.rs` | `Mounts` (volumes), `Vmm` (resuming), `Resize`, `Snapshots` (filling volumes), `Endings`, `Life`. That the code goes through the steps of `Life` was checked by reading it, and with real VMs by hand |
| `ownlab-daemon/src/logfile.rs` | `Logs`, `Follow` |
| `ownlab-daemon/src/mcp.rs` | `Edges` (protocol revisions). Each tool is a request to the API as whoever calls it |
| `ownlab-daemon/src/names.rs` | `Names` |
| `ownlab-daemon/src/network.rs` | `Daemon`, `Published` |
| `ownlab-daemon/src/policy.rs` | `Daemon`. Moving stores from before policies is tested |
| `ownlab-daemon/src/reconcile.rs` | `Reconcile` |
| `ownlab-daemon/src/recovery.rs` | `Startup`, `Trash` |
| `ownlab-daemon/src/registry.rs` | `Tokens`. Whether an image is in this registry is tested |
| `ownlab-daemon/src/sched.rs` | `Reconcile` |
| `ownlab-daemon/src/sleep.rs` | `Sleep`, `Published` (whom a connection wakes). That connections wait, and that those that come as it falls asleep aren't cut off, is tested |
| `ownlab-daemon/src/services.rs` | `Metadata`, `Names` |
| `ownlab-daemon/src/snapshots.rs` | `Snapshots` |
| `ownlab-daemon/src/store.rs` | `Store` |
| `ownlab-daemon/src/supervisor.rs` | `Listeners`, `Relay`. Starting and stopping the daemon's other half isn't covered |
| `ownlab-daemon/src/syslog.rs` | `Follow` (reading it). That two processes write it, and one of them replaces it, is tested |
| `ownlab-daemon/src/tailscale.rs` | `Serve` (what is served, once it is known which relay is whose). Running tailscaled isn't covered |
| `ownlab-daemon/src/tailscale/grants.rs` | `Grants`, `Tailnet` |
| `ownlab-daemon/src/tailscale/localapi.rs` | `Serve`. The rest is tailscaled's API |
| `ownlab-daemon/src/tailscale/relay.rs` | `turn_mem`, `turn_all`, `Relay` |
| `ownlab-daemon/src/trash.rs` | `Trash` |
| `ownlab-daemon/src/web/auth.rs` | `SignIn` |
| `ownlab-daemon/src/web/clients.rs` | `Clients` |
| `ownlab-daemon/src/web/mod.rs` | `Web` |
| `ownlab-daemon/src/web/oauth.rs` | `SignIn` |
| `ownlab-daemon/src/web/term.rs` | `Output` (all is there), `Clients` (frames). The loop that hands it to the browser was checked by reading |
| `ownlab-guest/src/adopt.rs` | `Client` (its files). The rest asks the kernel |
| `ownlab-guest/src/agent.rs` | `Output` (`exec`), `Guest` (stopping). The rest was tried with real VMs by hand |
| `ownlab-guest/src/lib.rs` | `Guest` (stopping). Making the workload's environment isn't covered |
| `ownlab-guest/src/mounts.rs` | `Mountpoints` |
| `ownlab-guest/src/output.rs` | `Output` |
| `ownlab-guest/src/reaper.rs` | `Guest` |
| `ownlab-guest/src/user.rs` | `Guest` |
| `ownlab-image/src/gc.rs` | `Images` |
| `ownlab-image/src/initrd.rs` | `Modules`. The archive's format isn't covered: with a mistake in it nothing boots |
| `ownlab-image/src/layers.rs` | `Layers` |
| `ownlab-image/src/pinned.rs` | `Client` |
| `ownlab-image/src/vm.rs` | `Disks`. Making disks is up to `qemu-img` |
| `ownlab-imds/src/server.rs` | `Metadata` |
| `ownlab-net/src/dns.rs` | `Dns` |
| `ownlab-net/src/egress.rs` | `Flows`, `Limiter` (how many), `Uplink` (where to), `Relay` |
| `ownlab-net/src/firewall.rs` | `Firewall`, `Learned`, `Wire`. The table that counts connections isn't covered: it can only refuse, and is tested with the kernel |
| `ownlab-net/src/ipam.rs` | `Ipam` |
| `ownlab-net/src/lib.rs` | `Cidr` (what of a range is public) |
| `ownlab-net/src/limit.rs` | `Limiter` |
| `ownlab-net/src/relay.rs` | `Relay`. That `tokio` and the kernel tell it of an end or an error is assumed; tested with real connections |
| `ownlab-net/src/tailnet.rs` | `Dns` (what a packet's flow is) |
| `ownlab-net/src/uplink.rs` | `Uplink`, `Clients` |
| `ownlab-nft/src/expr.rs` | `Nft`, `Wire`. Counting connections isn't covered: tested with the kernel |
| `ownlab-nft/src/queue.rs` | `Edges` (reading packets). Holding and letting go is tested with real connections |
| `ownlab-nft/src/rule.rs` | `Nft`, `Wire` |
| `ownlab-nft/src/set.rs` | `Ranges`, `Wire` |
| `ownlab-nft/src/wire.rs` | `Wire` |
| `ownlab-registry/src/http.rs` | `Registry` |
| `ownlab-registry/src/lib.rs` | `Registry` |
| `ownlab-registry/src/names.rs` | `RepoNames` |
| `ownlab-s3/src/chunked.rs` | `Chunked` |
| `ownlab-s3/src/lib.rs` | `Buckets`, `Sigv4` |
| `ownlab-s3/src/sigv4.rs` | `Sigv4` |
| `ownlab-s3/src/store.rs` | `Storage`, `Listing` |
| `ownlab-sched/src/lib.rs` | `Small` (delays). When a schedule is next due is up to the cron library |
| `ownlab-storage/src/lib.rs` | `Trash`, `Upkeep`. That copies are whole is tested |
| `ownlab-vmm/src/lib.rs` | `Vmm` |
| `ownlab-vmm/src/saved.rs` | `Vmm` |

## Without, but tested

These decide something, or depend on what the kernel, a library, or another program does. They
could have mistakes that no theorem rules out.

| File | Why |
| --- | --- |
| `ownlab-daemon/src/paths.rs` | Reads the configuration, with a library. What a setting means is up to its user |
| `ownlab-daemon/src/quota.rs` | Adds up what a project takes. Tested, as is that uploads at once can't take the same room |
| `ownlab-daemon/src/limited.rs` | Hands connections on to the web server. How many is `Limiter` |
| `ownlab-vmm/src/sandbox.rs` | Has the kernel make namespaces. What a VMM can still reach is tested from inside one |
| `ownlab-vmm/src/connect.rs` | Opens sockets and files without following links that a VMM made. Tested |
| `ownlab-daemon/src/drives.rs` | Asks ownlab OS. That a drive which isn't there isn't taken for an empty one is tested |
| `ownlab-daemon/src/databases/api.rs` | Turns requests into changes, which `Store`, `Apply` and `Trash` are about; who may make them is `Web` |
| `ownlab-daemon/src/stats.rs` | Reads numbers, which are only shown |
| `ownlab-guest/src/boot.rs` | Runs in the guest, which is only trusted with itself: what is proven of isolation holds whatever it does. Tested by hand, with real VMs. Where volumes go is `Mountpoints` |
| `ownlab-guest/src/net.rs` | As above. Masks and addresses have proofs about the code itself |
| `ownlab-image/src/oci.rs` | Downloads images, with a library that checks their digests; how layers are merged is `Layers`. Which image is used if the registry can't be reached was checked by reading, and that the last one is found without asking it is tested |
| `ownlab-imds/src/signer.rs` | Signs tokens, with a library, and keeps the key. Others check them, as the daemon takes none itself. Tested |
| `ownlab-net/src/links.rs` | Has the kernel make links and routes. Tested with real ones. Two links would get one name if 48 bits of their SHA-256 were the same |
| `ownlab-daemon/src/databases/stats.rs` | Reads numbers, which are only shown |
| `ownlab-daemon/src/telemetry.rs` | Only sent to where the configuration says |
| `ownlab-image/src/kernel.rs` | Which file is downloaded (`pinned.rs`) |
| `ownlab-nft/src/lib.rs` | Sends messages to the kernel, which `Wire` is about, and reads its answers. That has proofs about the code itself |
| `ownlab-cli/src/lib.rs` | The command line, which can do nothing that the API doesn't let it |
| `ownlab-cli/src/commands.rs` | The command line, which can do nothing that the API doesn't let it |
| `ownlab-cli/src/engine.rs` | The command line, which can do nothing that the API doesn't let it |
| `ownlab-cli/src/observe.rs` | The command line, which can do nothing that the API doesn't let it |
| `ownlab-cli/src/policy.rs` | The command line, which can do nothing that the API doesn't let it |

## Without

These only hold types and constants, or pass on and show what others decide. There is no statement
about them that would say more than they do. That doesn't mean they have no mistakes.

| File | Why |
| --- | --- |
| `ownlab-daemon/src/drives_none.rs` | There are no drives without ownlab OS |
| `ownlab-daemon/src/web/setup.rs` | A page that shows how to join the tailnet |
| `ownlab-daemon/src/lib.rs` | Starts the two halves of the daemon |
| `ownlab-image/src/firmware.rs` | Which file is downloaded (`pinned.rs`) |
| `ownlab-image/src/lib.rs` | Types |
| `ownlab-imds/src/lib.rs` | Types |
| `ownlab-net/src/ns.rs` | Has the kernel make namespaces |
| `ownlab-api/src/api.rs` | Types |
| `ownlab-api/src/error.rs` | Types |
| `ownlab-api/src/lib.rs` | Types |
| `ownlab-api/src/status.rs` | Types |
| `ownlab-client/src/lib.rs` | Sends requests |
| `ownlab-client/src/unix.rs` | Sends requests |
| `ownlab-cli/src/db.rs` | The command line, which can do nothing that the API doesn't let it |
| `ownlab-cli/src/drive.rs` | The command line, which can do nothing that the API doesn't let it |
| `ownlab-cli/src/login.rs` | The command line, which can do nothing that the API doesn't let it |
| `ownlab-cli/src/registry.rs` | The command line, which can do nothing that the API doesn't let it |
| `ownlab-cli/src/snapshot.rs` | The command line, which can do nothing that the API doesn't let it |
| `ownlab-cli/src/term.rs` | The command line, which can do nothing that the API doesn't let it |
| `ownlab/src/main.rs` | Calls the others |
