# Proofs

A model in [Lean 4](https://lean-lang.org) of the parts of ownlab that keep
instances apart, theorems about it, and test vectors that hold the Rust code to
it.

The proofs are about the model, not the Rust code itself. What ties the two
together is testing: `Vectors.lean` runs the model on made-up inputs and writes
its answers to `crates/*/testdata`, and `cargo test` has the Rust code give the
same ones. For the firewall that means the same netlink messages, compared by
hash. That catches a change to either side, but unlike a proof only for the
inputs tried. Some small functions have proofs about [the code itself](#the-code-itself),
too.

## Running

```console
$ nix develop .#proofs
$ just prove
```

This checks the proofs and rewrites the vectors. After changing code that is
modelled here, change the model to match, see that the proofs still hold, and
commit the new vectors. `cargo test` needs no Lean.

## What is proven

| Theorem | In words |
| --- | --- |
| `PolicyText.isolation` | A new connection from one instance reaches another only if both are of one project, whose policy, as text, has a line that permits it, and the sender is who its address says (`Daemon.isolation` is the same for rules that are read already) |
| `Daemon.projects_isolated` | Instances of different projects can't open connections to each other |
| `Daemon.permitted` | A connection the policy permits is forwarded |
| `Daemon.lan_unreachable` | An instance reaches a non-public IPv4 address through the uplink only if a line of its policy names a range inside a non-public one |
| `Daemon.addresses_unique` | No two live instances ever have an address in common, whatever happens to projects and subnets |
| `Learned.opened` | A hostname rule only opens public addresses that the instance itself was told for that name, and for no longer than the answer says (but at least a minute, and 30 seconds of grace) |
| `Grants.enter_instance`, `Grants.enter_granted` | A device on the tailnet only gets to an instance of a workload that an entry of the tailnet's policy names, on a port it names; `reach_granted` likewise for what workloads reach |
| `Grants.mistakes_void`, `Grants.*_matches` | One mistake in an entry voids it, and names and patterns match what they say, no more |
| `Firewall.forward_accept_iff` | Exactly which routed packets are accepted; `prerouting_accept_iff` and `input_accept_iff` likewise for packets arriving, and for those to the daemon |
| `Firewall.forward_empty` | An empty policy forwards nothing new |
| `Firewall.forward_established` | What must still hold for an open connection's packets |
| `Policy.effective_*` | Flows, internet targets, and bucket access are exactly those some line of the policy gives |
| `PolicyText.parse_printRule`, `parse_print_parse` | A rule that is written out reads back as the same rule, so no two are written alike, and nothing is lost by writing one that was read |
| `PolicyText.lines_apart` | What a line of a policy says, or a mistake in it, changes nothing about the others |
| `Dns.name_unique`, `Dns.parseQuery_spec` | The name that rules are matched against is the one the query has on the wire, and no other name looks like it |
| `Dns.response_matches` | Only a message with the query's ID that asks for the same name is taken for its answer |
| `Dns.response_addresses` | A response has the addresses it was made of, of the type asked for |
| `Dns.flowOf_packet` | The tailnet's policy is asked about the addresses, protocol, and port that the held packet has |
| `Names.answer_own_project`, `Names.answer_finds` | The DNS server tells an instance the addresses of running instances of its own project only, and finds every one of those by its name |
| `Names.forwarded` | A name under `ownlab.internal` is never asked elsewhere, nor is any other for a workload that may not reach the internet |
| `Names.tailnet_hidden` | A device on the tailnet gets the same answer about a workload that it may not connect to, whether it runs or not |
| `Uplink.resolve_safe` | The relay connects to nothing on the host itself, however the address is written, but its resolver for DNS |
| `Published.no_clash`, `Published.no_clash_own` | No two ports published on the host clash, of one project or of two, nor does one with the daemon's own, whatever changes were made to projects before |
| `Published.leads_to`, `Published.one_workload` | A connection to a published port gets only to a running instance of the one workload that publishes it |
| `Listeners.bound_iff`, `Listeners.failed_iff`, `Listeners.freed` | Each published port is listened on, also right after its address has changed, unless another program has it. That is then said, and the next try after it is free gets it |
| `Sigv4.same_request`, `Sigv4.keys_signed` | S3 requests with the same signed text are the same request: method, path, parameters, payload hash, and every header that says what a request does |
| `Chunked.signed_body` | A signed `aws-chunked` body is accepted as it was signed or not at all: chunks can't be altered, dropped, added, or moved |
| `Chunked.decode_write` | What a client writes in chunks is read back, whatever is in it |
| `Buckets.uses_allowed` | An S3 request of a workload reads and writes only buckets of its own project, and only as a grant says; copying reads its source, too |
| `Buckets.only_meant` | An object is only written, deleted, or read by an S3 request for just that, not by one for its tags or for a part of an upload |
| `Buckets.hidden` | A workload can't tell from any answer whether a bucket exists that it has no grant for |
| `Buckets.visible_resolves`, `Buckets.target_styles` | Buckets can be asked for by the names they are listed with, and are the same in the host and in the path |
| `Listing.pages_full`, `Listing.full_spec`, `Listing.page_spec` | Page after page lists each key, or the common prefix it rolls up into, exactly once and in order |
| `Listing.parseRange_within` | A range of bytes is within the object |
| `Storage.commit_atomic`, `Storage.delete_atomic` | If the daemon stops anywhere in a write or a deletion, the object is whole, the old or the new one, and all others are as they were |
| `Storage.reachable_whole` | No object is ever without its data, or with that of another |
| `Storage.condition_sound` | A conditional write happens exactly if what is there meets the condition |
| `Storage.complete_spec` | An upload in parts becomes the parts that the client names, in order, each the one with the ETag it gives |
| `Store.load_save`, `Store.others_kept`, `Store.scan_spec` | What is saved of a project is what is loaded, and saving one changes nothing of another |
| `Store.save_owned`, `Store.updateRun_owned` | A job's runs go with it, in the same transaction, and none is written down for a job that is gone |
| `Trash.step_effect`, `Trash.effects_all` | However requests about volumes and buckets follow each other, and wherever the daemon stops, nobody gets the data of another |
| `Trash.delete_safe`, `Trash.restore_safe`, `Trash.rollBack_safe` | Deleting, restoring, and undoing a database's restore lose nothing, wherever they are cut short: the data is still where it was, or where it was to go |
| `Trash.create_safe`, `Trash.attached` | What is new is empty, and an instance gets a volume with that volume's own data |
| `Trash.recovered` | After a restart every entry of the trash has its data there |
| `Trash.purge_safe` | Purging deletes the data of that entry only |
| `Apply.volume_kept`, `Apply.bucket_kept`, `Apply.rest_stays` | Whatever is applied, with `--prune` or not, each volume and bucket is still there or in the trash, and snapshots and what is in the trash stay |
| `Apply.plan_exact`, `Apply.empty_plan` | What `ownlab diff` says of workloads, volumes, buckets, secrets, and databases is what `apply` then does, no more and no less |
| `Apply.not_taken_over` | A database that replaces something made by hand, or the other way round, gets neither its data nor its instances |
| `Apply.again_nothing` | Applying the same manifest again changes nothing |
| `Images.base_stays`, `Images.running_stays`, `Images.named_stays` | Cleaning up images never deletes one that a VM's disk was made from, that an instance or a snapshot runs, or that a workload names and was pulled |
| `CloudInit.both_kept`, `CloudInit.mime_nested` | A VM's cloud-init gets the user's own user-data byte for byte, next to what ownlab sets up |
| `Reconcile.one_at_a_time`, `Reconcile.start_free` | No two instances of one replica ever run at once |
| `Reconcile.gets_there`, `Reconcile.none_left` | Whatever was changed: once those that a pass asked to stop have stopped, the next one leaves an instance for each replica that doesn't rest, of the workload as it is now, and no other |
| `Reconcile.done_once`, `Reconcile.comes_back`, `Reconcile.mark_done` | A replica that ran to completion doesn't run again, and after a restart of the daemon all others do |
| `Reconcile.runs_iff`, `Reconcile.clock_back` | A job runs if and only if its schedule had it run since the scheduler last looked, also after the clock was wrong |
| `Reconcile.outdated_spec` | Pruning a job's history keeps its newest runs and those that still run |
| `Resize.settles` | However quickly a workload's CPUs and memory are changed, its running instances end up with the last ones, or are replaced |
| `Metadata.secret_iff` | An instance reads a secret from the metadata service if and only if its workload, as it is now, is granted it |
| `Metadata.credential_current`, `Metadata.authorize_iff` | Temporary S3 credentials are good for what the workload is granted now, while the instance they were issued to is up; a session of the metadata service only lets in the address that made it |
| `Layers.merge_tree`, `Layers.deleted_stays`, `Layers.whiteout_spec`, `Layers.place_spec` | An image's files make a tree. What a layer deletes is gone, an entry changes nothing but its own path, and hard links keep their content |
| `Registry.step_good` | What was pushed to the registry can be pulled: whatever is uploaded, deleted and collected afterwards, a manifest that is there has all its layers there |
| `Registry.no_leak`, `Registry.route_path` | A registry token can't get at what is only in repositories it isn't for, by knowing its digest or by mounting it; a request is about the repository it names |
| `Upkeep.newer_left`, `Upkeep.outdated_only` | For each good backup that is pruned, as many newer good ones are left as are to be kept, at least one, however many failed since; backups taken by hand stay |
| `Upkeep.never_shrinks`, `Upkeep.outgrown_spec` | A volume never gets smaller, whatever sizes it is given in whatever order |
| `Mounts.written_once`, `Mounts.one_instance` | A volume that is written to is mounted once in its project, and no two instances ever have it at once, however mounts are changed |
| `Mountpoints.none_hidden`, `Mountpoints.all_mounted`, `Mountpoints.resolve_plain` | Each of a container's volumes is mounted where its path leads in the container, through the image's links, and none is hidden by another, whatever order they are listed in |
| `Life.stops`, `Life.nothing_left` | An instance that is told to stop does, whenever that is, also while its image is fetched or it boots; once it has finished, its VM doesn't run, and nothing is left of it |
| `Guest.stop_kept`, `Guest.told_own`, `Guest.told_all` | In a container, a request to stop isn't lost if it comes before the workload has started, and an exit code is that of the program that was run |
| `Guest.not_root`, `Guest.unknown_number` | A container runs as root only if its image says so, or names a user that has root's number; a number that the image doesn't know is in root's group |
| `Modules.order_spec` | Kernel modules are loaded after those they depend on, and none is left out |
| `Logs.capped`, `Logs.tail_spec` | An instance's logs take no more than twice their limit, and the end of what it printed is always there |
| `Follow.read_next`, `Follow.read_all` | `ownlab logs` shows all that an instance printed, in order and once, also when its log is replaced meanwhile, as long as it is no more than one file (64 MiB) behind |
| `Output.all_sent` | `exec` passes on all that a program printed before it says that it exited, however slowly that is taken, and whatever the program leaves behind; database backups are made with it |
| `Relay.in_order`, `Relay.heard_out` | Passing a connection on makes nothing up and mixes nothing up, and whoever can still be reached gets all that the other side sent, also if that one took nothing more itself |
| `Sleep.awake_in_use`, `Sleep.stays_awake` | A workload with an open connection isn't asleep, and a connection wakes one that is, which then stays awake until the connection ends |
| `Sleep.falls_asleep`, `Sleep.does_sleep`, `Sleep.awake_otherwise` | A workload falls asleep if and only if it has been up and unused for as long as it says, and never if it isn't to sleep or has changed |
| `Published.wakes_its_own` | The workload that a connection to a published port wakes is the one that it gets to |
| `Startup.running_is_running`, `Startup.only_old_settled` | A job run or backup that is said to be running is, and a new daemon only ends those of the last one |
| `Startup.restore_undone` | A database whose restore was cut short, wherever that was, has its previous data back after the next start, and nothing else changes |
| `turn_mem`, `turn_all` | A connection to a workload goes to an instance that it has now, and each gets its turn |
| `left_nil`, `left_database` | A project is only deleted once nothing is in it |
| `Edges.heldIn_all` | Every packet that the kernel holds for a decision is read as it was written, however many come at once |
| `Edges.current_agrees`, `Edges.earlier_says_nothing` | An agent's request does what its headers say |
| `Edges.only_safe` | Tokens are only sent over `https`, or within the machine |
| `Edges.same_runtime` | Instances only go on after a change if all that they were made from is as it was |
| `Edges.said_iff`, `Edges.workload_iff` | Every change is reported as an event, and nothing else |
| `Edges.matching_only` | `purge` only takes entries of the id or name that was given |
| `Edges.split_sum` | A duration is written as what it is |
| `Requests.nothing_missing`, `Requests.others_stay` | No request to the API leaves a workload or the policy with something that isn't there, and each changes only what it is about |
| `Requests.database_stays`, `Requests.data_kept` | What a database has made is only changed with the database, and deleting a volume or a bucket puts it in the trash |
| `Flows.step_good`, `Flows.steady` | All UDP flows of a source leave the host from one port while there are any, if the host gives it, which NAT traversal needs |
| `Client.answer_own` | Signing in from a terminal only ends with an answer to that sign-in, from the daemon that was asked |
| `Client.edit_spec` | Which programs the daemon runs can't be set over the API, and a change leaves all other settings as they are |
| `Client.pinned_right`, `Client.pinned_again` | The kernel and firmware that the daemon downloads are those it was tested with, whatever the server sends, and it does so once |
| `Client.replace_spec` | A guest that is resumed as another instance replaces its old name and addresses in its files, and nothing else |
| `Client.named_valid` | A workload that isn't given a name gets a valid one, whatever its image is called |
| `RepoNames.component_plain`, `RepoNames.tag_plain`, `RepoNames.split_inj` | No name of a repository or a tag leads out of the registry's directory, or to its own files, and no two lead to the same place |
| `Endings.succeeded_iff`, `Endings.crash_fails`, `Endings.gone_fails` | A run succeeded if and only if its workload exited with 0 in time, and its guest didn't crash. One that crashed, or was gone without a word, failed |
| `Disks.base_spec`, `Disks.base_kept` | Whatever a VM's disk names as its base image, the VMM is given only downloaded images and the workload's own; and a VM keeps the one it has |
| `Serve.ask_spec`, `Serve.served_iff` | On the tailnet, the registry, the console, and S3 are each found at their port, and a service leads to the workload that has it, and to no other |
| `Tokens.authenticate_iff` | Only a registry token's own secret gets what it is for, until it expires |
| `Snapshots.restore_spec`, `Snapshots.fork_spec` | Going back to a snapshot loses nothing, as what is in its volumes now goes to the trash; a fork shares no volume with what it was made from |
| `Snapshots.step_ready` | A workload that is to start from a snapshot finds it, and each snapshot can be deleted once the replicas that are to have started from it |
| `Snapshots.restore_pending`, `Snapshots.step_kept`, `Snapshots.step_found` | The volumes of a snapshot that was gone back to are filled from it, whatever becomes of the workload before it starts, and the snapshot stays until they are |
| `Vmm.adapt_spec`, `Vmm.queues_agree` | A VM brought back has the hardware its memory knows, but only the new instance's files, sockets, and TAPs, and is confined to them; its TAPs have as many queues as it opens |
| `Vmm.room_spec` | A VM can grow to what was asked for, less than 128 MiB short of it, and never beyond |
| `Tailnet.update_last` | What holds about the tailnet is what its last status says: a grant or a device that is gone there is gone here |
| `Clients.allows_iff` | A client that nobody registered is only sent a code where it published, or on the user's own machine |
| `Clients.public_spec` | What such a client publishes is only fetched from the internet, not from the host's networks, instances, or the tailnet |
| `Clients.read_encode`, `Clients.read_limited` | What `exec` sends to and from a guest is read as it was sent, and no guest makes the daemon take more than 4 MiB at once |
| `SignIn.access_was_approved` | An access token gives what someone signed in to the console approved, no more, for an hour at most, only while the passkey they had is registered, and to the API or to MCP but not both |
| `SignIn.authorize_approves`, `Web.within_iff` | Only a session of the console approves, and nothing that wasn't asked for |
| `SignIn.reuse_ends`, `SignIn.used_spends` | A refresh token that is used again ends the access it was for, however old it is |
| `SignIn.renews` | A client that didn't get an answer can ask again |
| `SignIn.code_once` | A code works once, for the client, address, and verifier it was made for |
| `SignIn.removed_ends` | Removing a passkey ends its sessions, and all access that was approved with it |
| `Renewal.request_works`, `Renewal.request_good` | However many processes share a sign-in, each request gets through while it lasts, whatever became of the tokens they have. It isn't lost if one is stopped, or an answer is, while renewing it |
| `Web.session_same_origin`, `Web.answered_host` | Other sites can't change anything through a signed-in browser |
| `Cidr.publicPart_*` | `public_part` keeps exactly a range's public addresses, in ranges that don't overlap, and leaves a range inside a non-public one whole |
| `Ranges.lookup_elements` | The markers `ranges` makes describe the same addresses as the ranges it was given |
| `Ipam.*` | Addresses and subnets handed out are free, allocation fails only when none is, and different IPv4 addresses give different IPv6 ones |
| `Limiter.*` | The limits of all, of a project, and of an instance hold, nobody is refused below them, one project alone never keeps another out, and slots neither leak nor underflow |
| `backoff_bounds`, `exact_value`, `path_unique`, `dns_unique` | Restart delays stay within 1 to 60 seconds, sizes are written exactly, and `project/name` paths and internal DNS names can't be confused |

There is no `sorry`. `Ownlab/Axioms.lean` fails the build if a theorem listed
there depends on anything but Lean's standard axioms.

## The code itself

[Kani](https://github.com/model-checking/kani) takes the compiled Rust code and
looks at all inputs of a given size at once. Where it finds nothing, the function
can't panic, overflow, or break what its proof says, for any of them. The proofs are
in `mod verified`, next to the code:

```console
$ nix develop .#verify
$ just verify
```

| Code | What holds | For |
| --- | --- | --- |
| `ownlab-net` `uplink.rs` | Which addresses are out of reach, also written as IPv6 ones | all addresses |
| `ownlab-net` `lib.rs` | No private, local or multicast address is public; which ones are the tailnet's | all addresses |
| `ownlab-net` `ipam.rs` | The gateway is in its subnet; room is counted right; two instances of a network never share an IPv6 address; IPv6 prefixes are local ones | all subnets and addresses |
| `ownlab-net` `tailnet.rs` | A connection is read off a packet as it is there, or not at all | packets up to 48 bytes |
| `ownlab-net` `dns.rs` | Reading an answer never panics | up to 42 bytes, two questions, two answers |
| `ownlab-nft` `lib.rs`, `queue.rs` | Reading one message of the kernel's never panics, and always gets further; nor does reading its explanation | up to 64 bytes, explanations up to 16 |
| `ownlab-nft` `set.rs` | Merged ranges hold the same addresses, and don't touch | three ranges of 256 addresses, at the start and the end of all IPv6 ones |
| `ownlab-api` `guest.rs` | A frame is read as it was written, and never longer than the limit | all headers and exit codes, payloads up to 4 bytes |
| `ownlab-s3` `lib.rs` | What is read of an object is inside it, and what was asked for | all sizes and numbers, once read from the text |
| `ownlab-sched` `lib.rs` | The wait before a restart grows, up to a minute | all numbers of restarts |
| `ownlab-daemon` `sched.rs` | A job is due exactly when its time has come | all times |
| `ownlab-daemon` `tailscale/relay.rs` | Someone has the turn if there is anyone | up to four targets, any count |
| `ownlab-guest` `net.rs` | Network masks, and addresses as the kernel takes them | all prefixes and addresses |
| `ownlab-vmm` `lib.rs` | There is a queue, and no more than vCPUs or the limit | all numbers of vCPUs |

All else is tied to its model by tests only. Kani can't do much about code that waits,
talks to others, or keeps data in maps and on disk, which most of ownlab does. It is
taken at its word, like Rust's compiler, and some proofs leave out a function: reading DNS answers takes
skipping a name to do what its own proof says, and the others leave out how an error is
worded and the standard library's conversion to text.

## What they assume

- **The kernel** evaluates rules as `Nft.lean` says, and `Wire.lean` says the
  same in netlink messages as `Firewall.lean` does in rules. Connection tracking
  is taken at its word: a packet's state is an input.
- **The ruleset is loaded.** What is known to have kept it from loading is
  covered by `Firewall.ruleset_loads`.
- **Live instances come and go as `Daemon.Reachable` says**: they only get
  addresses from `new_instance`, and keep them until they finish. Then no two
  have the same one (`World.Unique`, which `isolation` asks for).
- **Libraries read and write addresses consistently** (`NetText.Lawful`): what
  they write they read as the same range, and they don't care about case.
- **Signatures can't be forged**, and no two texts have the same one. SHA-256 and
  HMAC aren't modelled.
- **The daemon's settings stay the same** for `Published.no_clash`: a project that
  was fine may have a port that clashes with the registry's once that has moved.
  The daemon then says that it can't bind it.
- **The WebAuthn library** says rightly whether a browser has a passkey, secrets
  can't be guessed, and no two have the same hash. What takes a lock is taken to
  happen at once.
- **Renaming and removing files is atomic and lasts in order**, for
  `Storage.*` and `Trash.*`, and every write gets a file name of its own (a random UUID).
- **What holds the store's write lock is alone** (`Trash.*`), and who writes to a
  file goes on writing to it when it is renamed. `cargo test` stops the real
  requests wherever they wait for something.
- **Instances can be started and do stop** for `Reconcile.gets_there`, and the cron
  library finds the next time on a schedule for `Reconcile.runs_iff`.
- **A VMM that says it resized its VM did** (`Resize.settles`).
- **Each step of an instance's life ends** (`Life.stops`): making its disks, booting, and
  shutting down have time limits, or are cut short. That the code goes through the steps of
  `Life.lean` was checked by reading it; only an instance that can't start is tested.
- **The kernel doesn't give a process the number of one that has only just ended**
  (`Guest.told_own`). It goes through all others first.
- **A pipe or a terminal holds no more than 1 MiB** (`Output.all_sent`), the kernel's limit unless
  root in the guest asks for more.
- **A log that was replaced isn't written to any more** (`Follow.read_next`), which is so as one
  task writes it.
- **The host doesn't give a flow a port that another of that source has** (`Flows.step_good`),
  unless it was asked for.
- **Nobody changes a downloaded file while the daemon runs** (`Client.pinned_right`): it is checked
  once after each start.
- **Volumes have no links where other volumes are mounted in them** (`Mountpoints.none_hidden`).
- **Rules are loaded when something changes.** The theorems are about the rules
  for the state at hand, not about the moments until `refresh` has loaded them.
- **No instance has a link-local address** (`World.Routable`): they are all from
  the host's `ipv6_prefix`.

## What is not covered

[COVERAGE.md](COVERAGE.md) goes through every source file. In short:

- cloud-hypervisor and the guests' kernel: only what the VMM is told to make is
  modelled (`Vmm.lean`), not what it does.
- That Tailscale says the truth about a device. What is made of it is covered.
- Drives: ownlab OS's own daemon, which isn't in this repository, sets them up.
- What becomes of a connection that breaks: whoever is at the other end sees it closed, as if that
  was all. And if a client of a forwarded socket has stopped sending, and then takes more than two
  seconds over the last of an answer, cloud-hypervisor throws away what is left.
- A VM's console misses output if whoever watches is too slow. The log has all of it.
- What the MCP server's tools do. Each is a request to the daemon's API as whoever calls
  it, so what `Web.lean` and `SignIn.lean` say of those holds for tools, too.
- The command line, the web console's pages, and what is only shown.
- That the daemon's parts are put together right, beyond the order in which it starts: Rust's compiler
  checks that nothing takes requests or starts instances before `recover` is done.

## Findings

Bugs that came up while writing the proofs, all fixed since. The theorems are
about the fixed code; each needed the fix.

**One range inside another kept the whole ruleset from loading.** `nf_tables`
refuses a range in `egress4` or `egress6` that comes after one it lies within,
for the same source, protocol, and port (`Firewall.nested_ranges_fail`). A policy
such as `worker -> internet: 1.0.0.0/8:443, 1.2.0.0/16:443` made the transaction
fail, so the firewall stayed as it was, for all projects: new instances got no
access, and access that was taken away remained. Ranges within others are left
out now, which always loads (`Firewall.ruleset_loads`) and allows the same
(`Firewall.outermost_same`).

**Neighbor discovery wasn't held to its source address.** ICMPv6 types 133 to 136
were accepted from an instance whatever source address they carried. Where a
policy let `a` reach `b` on any port, any instance that knew their addresses, of
any project, could send `b` such packets as if from `a`. They must come from the
instance's own address now, or a link-local one or none
(`Firewall.prerouting_accept_iff`), which policies are never about.

**Instances of a deleted workload got what a new one of its name may do.** They
take up to a minute to stop. If the workload was made anew in that time, they had
the new one's connections, and could read its secrets, use its buckets, and get
identity tokens as it. `Daemon.World.effective` gives them nothing.

**An address could be given out while an instance still had it.** Only instances
on an equal IPv4 subnet were looked at. A deleted project's IPv6 subnet can go to
a new project with another IPv4 subnet, though, where some project has one that
was chosen by hand. A new instance could then get the IPv6 address of one that
was still stopping, which passed for it (`Daemon.addresses_unique`).

**S3 signatures didn't cover all that a request does.** Whoever saw a signed
request could make another of it that passed for signed, for 15 minutes. A signed
header that isn't text was left out of what is signed, so with a second `Host`
before the real one the request went to another bucket. `x-amz-*` headers didn't
have to be signed, but were acted on: `x-amz-copy-source` made a write a copy.
A header on two lines is signed like one with a comma, but only the first line
was read. And the order of a parameter that is given twice isn't signed, but the
last one counted. All `x-amz-*` headers must be signed now, which AWS requires
too, and these requests are refused (`Sigv4.same_request`), or mean the same in
either order (`Sigv4.params_perm`).

**Workloads could tell which buckets exist.** Without a grant, writing to a bucket
that exists was refused for having no write grant, and to one that doesn't for
having no read grant; creating or deleting one, or an operation that isn't
supported, was answered differently, too. Only names in the workload's own project
could be found out. The answer is the same now (`Buckets.hidden`).

**An upload could be completed with another part than the client meant.** The ETags
that clients give for the parts weren't looked at. A part that was uploaded again
in between went into the object silently. S3 refuses that, and so does ownlab now
(`Storage.complete_spec`).

**A copied refresh token could go unnoticed.** Using one again ends the access it
was for, as it must have been copied. But only the last one used was remembered.
Whoever copied one while the client was away for a few hours, and renewed it more
than once, kept the access: the client's own token wasn't known any more, so it
was just asked to sign in again. All refresh tokens of a client now share a part
that tells what they belong to (`SignIn.reuse_ends`).

**The console's cookie counted in requests with a token.** Requests that change
something must come from the console's own pages, unless they carry a token, which
is then all that counts. For managing passkeys and approving access the cookie
counted anyway. Browsers don't let other sites send such requests, so nobody could
use this, but nothing in ownlab prevented it (`Web.session_same_origin`).

**A passkey could outlive `ownlab web reset`.** If one was being registered in a
session at the very moment of the reset, it could be added right after. Now the
session is looked at again when the passkey is added.

**A new volume could get the data of a deleted one.** Deleting changes the record
first and then moves the data. If the daemon stopped in between, it moved the data
at its next start, but not if there was a new volume of that name, as when a
snapshot or a database's backup is restored. That then had the old data, and the
trash had none. The same happened if the data couldn't be moved, such as when its
drive was gone for a moment, and a volume of that name was made before a restart.
Restoring under another name that was cut short left data that nothing referred to,
for the next volume of that name. And a workload that was deleted while an instance
of it started could leave such data, too. The entries now say where their data may
still be, and nothing else gets that place before it is moved (`Trash.create_safe`,
`Trash.attached`).

**A service that became a job went on running.** Giving a workload a schedule left
its instances running for good, next to its runs. With `concurrency: forbid` there
weren't any runs, as something was still running (`Reconcile.none_left`).

**One replica that was done kept the others from coming back.** It was remembered of
a whole workload that it had run to completion. If one replica of three exited with
0 under `restart: on-failure`, the other two weren't started again after a restart
of the daemon (`Reconcile.mark_done`, `Reconcile.comes_back`).

**A deleted workload could be started once more.** The reconciler and the scheduler
read what is wanted, and then took the lock under which instances are disowned. A
workload that was deleted in between got a new instance, which one made anew under
its name at once would have taken for its own. They read it under the lock now.

**A clock that had been ahead kept jobs from running.** The next run was worked out
from the wrong time. Until the clock got there, no job ran (`Reconcile.clock_back`).

**Older backups were deleted before the new one was safe.** The contents of a
backup's `backup.json`, its directory and its name weren't synced to disk. With
`keep = 1`, losing power after a backup could have left neither it nor the one
before. `Upkeep.newer_left` assumes that a backup that succeeded is there.

**A stopped workload's address went on being served on the tailnet.** The relay
behind a Tailscale Service was told every few seconds where its workload's instances
are, and while tailscaled didn't answer, not at all. Addresses are given out again
at once, the lowest first, so another project's workload could be sent what was
meant for one that had just stopped. The relay now looks for each connection.

**Images that write through a link of a lower layer didn't build.** Where `lib` links
to `usr/lib`, some builders write `lib/x` in a later layer. It was put in the merged
image as it was, and `mkfs.erofs` refuses a file that is in a link (`Layers.merge_tree`).
Paths are now followed within the image, as other runtimes do.

**Garbage collection deleted images.** A registry's repository `a/b` is in the
directory of `a`. Once there was nothing left in `a`, collecting garbage removed its
directory, and all images of `a/b` with it (`Registry.step_good`).

**Repositories called `manifests` couldn't be used.** A request for
`k8s/manifests/blobs/uploads/` was taken for the manifest `blobs/uploads/` of `k8s`,
so nothing could be pushed (`Registry.route_path`).

**A manifest could be damaged for good.** Manifests weren't synced to disk before
they had their name. After a power cut one could be empty, and pushing it again
didn't help, as it was there already. `Registry` takes what is stored to be whole.

**A guest's agent answered whoever connected.** It runs commands as root. Nothing but
the host can connect with the kernels that ownlab comes with, unless they have a
loopback for vsock, but it didn't look. It does now.

**Some snapshots couldn't be deleted.** A workload of three replicas went back to a
snapshot, and was scaled to one before the others had started. It then waited for them
for good, and the snapshot was refused to be deleted. If it was scaled up again months
later, the new replicas started from it (`Snapshots.step_ready`). Also, what was left of
one whose deletion was cut short stayed on disk for good.

**Tagging an S3 object replaced it.** `PUT key?tagging`, as `aws s3api
put-object-tagging` sends it, stored the tags' XML as the object, and `DELETE
key?tagging` deleted the object. It was the same with `acl` and others. What isn't
supported is now refused as such (`Buckets.only_meant`). The model had missed it at
first, since it only had the parameters that the code looked at.

**`ownlab apply --prune` deleted all snapshots of the project.** It made the project
anew from the manifest, which doesn't have snapshots, and they had been forgotten in the
list of what is carried over. The plan didn't mention them, and their files were deleted
within the hour. Pruning now takes away what manifests have, and leaves all else
(`Apply.rest_stays`).

**A database could take over what it replaced.** If a workload and a volume called `db`
were replaced by a database called `db` in one `apply --prune`, only the names were
compared. The workload's instance went on running and passed for the database's server,
and the database was given the volume with the data in it, though the plan said that it
goes to the trash. It was the same the other way round (`Apply.not_taken_over`). And a
secret listed without a value under the name of one that went with its database was gone
without a word; it is refused now.

**VMs could lose their base images after ownlab's data was moved.** A VM's disk names the
image it was made from by its path. With the data in another directory, such as after
restoring a backup, no disk seemed to use the images there, and those not used in the last
week were deleted at once. Moving the data back didn't help then (`Images.base_stays`).

**User-data was garbled when a VM had SSH keys or volumes.** The user's own data and
what ownlab sets up are then sent as one MIME document. cloud-init takes what isn't ASCII
in one to be Latin-1, so an `é` in a script or in a key's comment came out as something
that isn't UTF-8, and a cloud-config with it wasn't read at all. Parts are sent in base64
now (`CloudInit.both_kept`). MIME documents that begin with `MIME-Version:` were taken for
plain text and ignored, and `#cloud-config-jsonp` for a cloud-config. This was tried with
cloud-init 26.2 itself; `CloudInit` has a reader of its own.

**A deleted job could leave runs behind.** They were deleted after the job. If the daemon
stopped in between, or a run ended or began at that moment, they stayed, and a job made
later under that name had them in its history. They now go in one transaction
(`Store.save_owned`).

**A request could fail after the daemon had restarted.** The CLI and the MCP servers that
agents run share a sign-in. One whose token didn't work took the one another had got since
from the file. If the daemon had restarted after that, too, it didn't work either, and the
request failed instead of asking for a new one (`Renewal.request_works`).

**A restore could overwrite the data it had put aside.** It stopped the database's server,
and then waited its turn to replace the volume. If someone started the database in
between, the server went on with the old volume, which was in the trash by then, and the
backup was loaded into that. `Trash.rollBack_safe` takes it that nobody else has the
volume. The server is now stopped for as long as its volume is replaced, which is tested,
but not part of a model.

**A stopped instance could overwrite the disk of the next one.** Starting from a snapshot
copies its disks. An instance that was stopped meanwhile was gone at once, but the copying
went on: into the same file as that of the next instance, and then into the place of its
volume, VM disk, or scratch disk, which may have been from another snapshot. Copies that
nobody waits for any more don't go anywhere now. This is tested, but not part of a model.

**A volume could be mounted twice by one workload.** Only mounts of two workloads were
compared. Each mount is a disk of the VM, and two that write to one filesystem break it.
cloud-hypervisor locks its disks, which should have kept such a VM from starting at all.
It is refused now, unless all mounts are read-only (`Mounts.written_once`).

**An image could be damaged for good.** A container image that was just built wasn't synced
to disk before it was taken to be there. After a power failure it could have been empty,
and would have been used like that for as long as anything named it. This, and the next,
were found by reading, and not seen to happen.

**An instance could get the name of a running one.** Names end in five random characters,
and nobody looked whether one was taken. The new instance would have replaced the other in
the daemon's books, whose VM went on running (`Mounts.Step.start` asks for a free name).

**A port went away when only its address changed.** With `127.0.0.1:8080` changed to
`0.0.0.0:8080`, the old listener was told to stop, but still there when the new one was
bound, which failed (`Listeners.bound_iff`). Ports that couldn't be bound were meant to be
tried again every 30 seconds. Whether there were any was looked up before the answer that
says so had come, though, so nothing was tried until something else was published or
unpublished. The same held for a port that another program had for a moment.

**A job could start while the daemon stopped.** Instances are asked to stop once. A run that
was started after that, by hand or by its schedule, went on until the daemon gave up waiting
after 75 seconds and its VM was killed, with its volumes in use. This is tested, but not
part of a model.

**Requests were answered before the daemon had recovered.** A restore of a backup that was
asked for in that moment was taken for one that the last daemon hadn't finished, and undone.
Requests now wait until what was left is dealt with. This was found by reading, and not seen
to happen.

**An instance could be left with CPUs or memory that were changed again.** When a size was
changed twice in quick succession, nothing kept the two resizes in order. If the first came
last, the instance kept its size, and nothing looked again (`Resize.settles`). They take turns
now, and each reads the size when it is its turn. It was the same for a workload
whose size was changed after it went back to a snapshot and before it ran: it kept the size
that it had in the snapshot. That case is part of the model, but hasn't been tried with a real
VM.

**Resizing replaced instances that could have been resized.** One that was stopping, such as
after scaling down, can't be resized. That was taken to mean that all had to be replaced.

**Going back to a snapshot could leave volumes empty.** The data was copied when the workload
started from the snapshot. If the workload was changed before that, or started by hand with
`ownlab start`, it no longer started from the snapshot, and nothing was copied: its volumes
were new and empty, with the data from before in the trash. A fork lost its copy altogether,
and a VM went on with its old disk, or a fork of one with a new one. Each volume now knows
what it is to be filled from until it is (`Snapshots.restore_pending`, `Snapshots.step_kept`),
also in the trash, and the snapshot can't be deleted before (`Snapshots.step_found`). A VM
boots from the snapshot's disk. That was not tried with a real VM.

**Volumes were hidden, and what was written to them lost.** A container's volumes were mounted
in the order they are listed in, so one on `/data/sub` listed before one on `/data` was behind
it (`Mountpoints.none_hidden`). One below `/run` was behind the file system that is mounted there
after. The workload wrote to the outer volume, or to memory, and nothing said so. Two on the
same path are refused now.

**Containers with a volume behind a link didn't boot.** Images have `/var/run` as a link to
`/run`, which was followed from the root of the initramfs (`Mountpoints.resolve_plain`).

**Containers that run as a number were in the wrong group.** For a `USER` that isn't in the image's
`/etc/passwd`, the group was the same number, not root's as with Docker, so files that images
make writable for that group weren't (`Guest.unknown_number`).

**`ownlab logs` left output out.** When a log was full and a new one was begun, `--follow` went on
with the new one, without what it hadn't read of the old one (`Follow.read_next`). If the new one had
already grown past that place, its beginning was missing, too. Without `--follow`, only the
newest file was shown, which right after the change is almost nothing. Both files are shown
now.

**A workload couldn't be deleted because of a bucket.** Workloads and buckets may have the same
name. A policy that named the bucket kept the workload from being deleted, and the other way
around, though nothing in it was about that one (`Requests.Project.used`).

**The daemon's keys could be lost in a power failure.** The key that identity tokens are signed with
was written in place and not synced. If power failed right after the first start, the file could
have been empty, and the daemon wouldn't have started again. It was the same for the S3 keys
and the IPv6 prefix. This was found by reading, and not seen to happen.

**Backups could be cut short, and count as good.** Once a program that `exec` ran had exited, the
guest gave what it had printed one second to get through, and then said that it was done. If
the host took longer, as with a busy disk, up to 64 KiB at the end were missing, with exit code 0
(`Output.all_sent`). Database backups are dumped that way. With real VMs and a reader that waits a few
seconds, 4 of 303 runs lost their end like this. In 2 more, the connection was lost, as the guest
closed it before all was read. With both fixed, 606 of 606 were whole. This was tried with
`ownlab exec`, not with a backup. **Backups from before may be incomplete**: `pg_restore -f /dev/null` reads a dump
to its end, while `--list` only looks at its beginning.

**Small ones.** `--volume data:/srv:ro:rw` was taken without a word about its end. A generated name
could end in `-`, which is refused, if a random number had no letters in it.

**An answer could get lost if the server didn't want the rest of the question.** A web server that
refuses an upload says so and closes the connection while the client is still sending. Where ownlab
passes connections on (published ports, services on the tailnet, and what instances reach on the
internet), it gave up on both directions once one failed, with the answer in its hands
(`Relay.heard_out`). With a real VM behind a published port, and a server that closes at once, 363 of
400 clients didn't get the answer. Now all 400 do.

**A restore waited for ever if its backup couldn't be read.** The error was only noted for debugging,
and `pg_restore` went on waiting for the rest. Now the restore fails, and is undone. Found by reading.

**Undoing a restore was reported as data being deleted.** After a failed restore the events said
that the database's previous data was purged, while it had just been put back.

**An address without `https://` was refused if there was another one in it**, as in
`ownlab.example.ts.net/login?next=https://...`, pasted from a browser (`Edges.normalize`). And a
daemon at `[::1]` was called `[` unless it was given a name.
