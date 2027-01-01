# What is covered

Every source file, and what is proven about it. `cargo test` fails if one is missing
here.

A model covers the decisions that a file makes, not all of its code: its first lines say
which functions it is about. "Tested" means by `cargo test` only.

## With a model

| File | Models |
| --- | --- |
| `ownlab-api/src/auth.rs` | `Web` |
| `ownlab-api/src/guest.rs` | `Clients` (frames) |
| `ownlab-api/src/manifest.rs` | `Mounts`. The other checks refuse one field each, and are tested |
| `ownlab-api/src/name.rs` | `Small` |
| `ownlab-api/src/net.rs` | `PolicyText` |
| `ownlab-api/src/policy.rs` | `Policy`, `PolicyText` |
| `ownlab-api/src/size.rs` | `Small` |
| `ownlab-client/src/login.rs` | `Client` (through a browser here). The daemon's side is `SignIn` |
| `ownlab-client/src/remote.rs` | `Renewal` |
| `ownlab-daemon/src/api/resources.rs` | `Requests`. That a volume which a running instance still has isn't deleted was checked by reading |
| `ownlab-daemon/src/api/routes.rs` | `Web` |
| `ownlab-daemon/src/api/settings.rs` | `Client` |
| `ownlab-daemon/src/api/terminal.rs` | `Follow` (logs). Consoles and `exec` pass bytes on, which isn't covered |
| `ownlab-daemon/src/api/workloads.rs` | `Requests`. Starting and stopping is `Reconcile` |
| `ownlab-daemon/src/apply.rs` | `Apply` |
| `ownlab-daemon/src/cloudinit.rs` | `CloudInit` |
| `ownlab-daemon/src/daemon.rs` | `Daemon`, `Published`, `Apply` (disowned instances) |
| `ownlab-daemon/src/databases/backup.rs` | `Upkeep` (which are deleted), `Trash` (undoing a restore). Dumping and loading are PostgreSQL's |
| `ownlab-daemon/src/databases/mod.rs` | `Apply` (what a database makes) |
| `ownlab-daemon/src/grow.rs` | `Upkeep` |
| `ownlab-daemon/src/housekeeping.rs` | `Images`. That it is told of all that is in use is tested |
| `ownlab-daemon/src/instance.rs` | `Mounts` (volumes), `Vmm` (resuming), `Resize`, `Snapshots` (filling volumes), `Endings`, `Life`. That the code goes through the steps of `Life` was checked by reading it, and with real VMs by hand |
| `ownlab-daemon/src/logfile.rs` | `Logs`, `Follow` |
| `ownlab-daemon/src/names.rs` | `Names` |
| `ownlab-daemon/src/network.rs` | `Daemon`, `Published` |
| `ownlab-daemon/src/policy.rs` | `Daemon`. Moving stores from before policies is tested |
| `ownlab-daemon/src/reconcile.rs` | `Reconcile` |
| `ownlab-daemon/src/registry.rs` | `Tokens`. Whether an image is in this registry is tested |
| `ownlab-daemon/src/sched.rs` | `Reconcile` |
| `ownlab-daemon/src/services.rs` | `Metadata`, `Names` |
| `ownlab-daemon/src/snapshots.rs` | `Snapshots` |
| `ownlab-daemon/src/store.rs` | `Store` |
| `ownlab-daemon/src/supervisor.rs` | `Listeners`. Starting and stopping the daemon's other half isn't covered |
| `ownlab-daemon/src/tailscale.rs` | `Serve` (what is served, once it is known which relay is whose). Running tailscaled isn't covered |
| `ownlab-daemon/src/tailscale/grants.rs` | `Grants`, `Tailnet` |
| `ownlab-daemon/src/tailscale/localapi.rs` | `Serve`. The rest is tailscaled's API |
| `ownlab-daemon/src/trash.rs` | `Trash` |
| `ownlab-daemon/src/web/auth.rs` | `SignIn` |
| `ownlab-daemon/src/web/clients.rs` | `Clients` |
| `ownlab-daemon/src/web/mod.rs` | `Web` |
| `ownlab-daemon/src/web/oauth.rs` | `SignIn` |
| `ownlab-guest/src/adopt.rs` | `Client` (its files). The rest asks the kernel |
| `ownlab-guest/src/lib.rs` | `Guest` (stopping). Making the workload's environment isn't covered |
| `ownlab-guest/src/mounts.rs` | `Mountpoints` |
| `ownlab-guest/src/reaper.rs` | `Guest` |
| `ownlab-guest/src/user.rs` | `Guest` |
| `ownlab-image/src/gc.rs` | `Images` |
| `ownlab-image/src/initrd.rs` | `Modules`. The archive's format isn't covered: with a mistake in it nothing boots |
| `ownlab-image/src/layers.rs` | `Layers` |
| `ownlab-image/src/pinned.rs` | `Client` |
| `ownlab-image/src/vm.rs` | `Disks`. Making disks is up to `qemu-img` |
| `ownlab-imds/src/server.rs` | `Metadata` |
| `ownlab-net/src/dns.rs` | `Dns` |
| `ownlab-net/src/egress.rs` | `Flows`, `Limiter` (how many), `Uplink` (where to). Passing bytes on is tested with real connections |
| `ownlab-net/src/firewall.rs` | `Firewall`, `Learned`, `Wire` |
| `ownlab-net/src/ipam.rs` | `Ipam` |
| `ownlab-net/src/limit.rs` | `Limiter` |
| `ownlab-net/src/tailnet.rs` | `Dns` (what a packet's flow is) |
| `ownlab-net/src/uplink.rs` | `Uplink`, `Clients` |
| `ownlab-nft/src/expr.rs` | `Nft`, `Wire` |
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

## Without

These could have mistakes that no theorem rules out.

| File | Why |
| --- | --- |
| `ownlab-daemon/src/inner.rs` | Starts everything, in an order that isn't proven. What it recovers is: `Trash`, `Reconcile`. That ports are tried again is tested |
| `ownlab-daemon/src/paths.rs` | Reads the configuration |
| `ownlab-daemon/src/tailscale/relay.rs` | Passes connections on. That they get to the right workload is tested |
| `ownlab-daemon/src/drives.rs` | Asks ownlab OS |
| `ownlab-daemon/src/drives_none.rs` | There are no drives |
| `ownlab-daemon/src/api.rs` | Turns requests into changes, which `Store`, `Apply` and `Trash` are about; who may make them is `Web` |
| `ownlab-daemon/src/databases/api.rs` | As above, and what a database makes is `Apply` |
| `ownlab-daemon/src/databases/exec.rs` | Passes bytes on, in the frames of `Clients` |
| `ownlab-daemon/src/web/term.rs` | Passes bytes on |
| `ownlab-daemon/src/mcp.rs` | Each tool is a request to the API as whoever calls it |
| `ownlab-daemon/src/web/setup.rs` | A page that shows how to join the tailnet |
| `ownlab-daemon/src/events.rs` | Only shown |
| `ownlab-daemon/src/stats.rs` | Only shown |
| `ownlab-daemon/src/databases/stats.rs` | Only shown |
| `ownlab-daemon/src/telemetry.rs` | Only sent to where the configuration says |
| `ownlab-daemon/src/lib.rs` | Starts the two halves of the daemon |
| `ownlab-guest/src/agent.rs` | Runs in the guest, which is only trusted with itself: what is proven of isolation holds whatever it does. Not tested |
| `ownlab-guest/src/boot.rs` | As above, but only tested by hand. Where volumes go is `Mountpoints` |
| `ownlab-guest/src/net.rs` | As above, but not tested |
| `ownlab-image/src/oci.rs` | Downloads and unpacks images; how layers are merged is `Layers` |
| `ownlab-image/src/firmware.rs` | Which file that is |
| `ownlab-image/src/kernel.rs` | Which file that is |
| `ownlab-image/src/lib.rs` | Types |
| `ownlab-imds/src/signer.rs` | Signs tokens, with a library |
| `ownlab-imds/src/lib.rs` | Types |
| `ownlab-net/src/links.rs` | Has the kernel make links and routes |
| `ownlab-net/src/ns.rs` | Has the kernel make namespaces |
| `ownlab-net/src/lib.rs` | Constants |
| `ownlab-nft/src/queue.rs` | Holds packets until the kernel is told what to do with them |
| `ownlab-nft/src/lib.rs` | Sends messages to the kernel |
| `ownlab-api/src/api.rs` | Types |
| `ownlab-api/src/error.rs` | Types |
| `ownlab-api/src/lib.rs` | Types |
| `ownlab-api/src/resource.rs` | Types, and which changes need new instances. Tested |
| `ownlab-api/src/status.rs` | Types |
| `ownlab-client/src/lib.rs` | Sends requests |
| `ownlab-client/src/unix.rs` | Sends requests |
| `ownlab-client/src/hosts.rs` | Keeps the user's sign-ins. Tested |
| `ownlab-cli/src/lib.rs` | The command line, which can do nothing that the API doesn't let it |
| `ownlab-cli/src/commands.rs` | As above |
| `ownlab-cli/src/db.rs` | As above |
| `ownlab-cli/src/drive.rs` | As above |
| `ownlab-cli/src/engine.rs` | As above |
| `ownlab-cli/src/login.rs` | As above |
| `ownlab-cli/src/observe.rs` | As above |
| `ownlab-cli/src/parse.rs` | As above |
| `ownlab-cli/src/policy.rs` | As above |
| `ownlab-cli/src/registry.rs` | As above |
| `ownlab-cli/src/snapshot.rs` | As above |
| `ownlab-cli/src/term.rs` | As above |
| `ownlab-cli/src/trash.rs` | As above |
| `ownlab/src/main.rs` | Calls the others |
