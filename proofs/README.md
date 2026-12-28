# Proofs

A model in [Lean 4](https://lean-lang.org) of the parts of ownlab that keep
instances apart, theorems about it, and test vectors that hold the Rust code to
it.

The proofs are about the model, not the Rust code itself. What ties the two
together is testing: `Vectors.lean` runs the model on made-up inputs and writes
its answers to `crates/*/testdata`, and `cargo test` has the Rust code give the
same ones. For the firewall that means the same netlink messages, compared by
hash. That catches a change to either side, but unlike a proof only for the
inputs tried.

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
| `Daemon.isolation` | A new connection from one instance reaches another only if both are of one project, whose policy has a line that permits it, and the sender is who its address says |
| `Daemon.projects_isolated` | Instances of different projects can't open connections to each other |
| `Daemon.permitted` | A connection the policy permits is forwarded |
| `Daemon.lan_unreachable` | An instance reaches a non-public IPv4 address through the uplink only if a line of its policy names a range inside a non-public one |
| `Firewall.forward_accept_iff` | Exactly which routed packets are accepted; `prerouting_accept_iff` and `input_accept_iff` likewise for packets arriving, and for those to the daemon |
| `Firewall.forward_empty` | An empty policy forwards nothing new |
| `Firewall.forward_established` | What must still hold for an open connection's packets |
| `Policy.effective_*` | Flows, internet targets, and bucket access are exactly those some line of the policy gives |
| `Cidr.publicPart_*` | `public_part` keeps exactly a range's public addresses, in ranges that don't overlap, and leaves a range inside a non-public one whole |
| `Ranges.lookup_elements` | The markers `ranges` makes describe the same addresses as the ranges it was given |
| `Ipam.*` | Addresses and subnets handed out are free, allocation fails only when none is, and different IPv4 addresses give different IPv6 ones |
| `Limiter.*` | The limits hold, nobody is refused below them, and slots neither leak nor underflow |
| `backoff_bounds`, `exact_value`, `path_unique`, `dns_unique` | Restart delays stay within 1 to 60 seconds, sizes are written exactly, and `project/name` paths and internal DNS names can't be confused |

There is no `sorry`. `Ownlab/Axioms.lean` fails the build if a theorem listed
there depends on anything but Lean's standard axioms.

## What they assume

- **The kernel** evaluates rules as `Nft.lean` says, and `Wire.lean` says the
  same in netlink messages as `Firewall.lean` does in rules. Connection tracking
  is taken at its word: a packet's state is an input.
- **The ruleset is loaded.** What is known to have kept it from loading is
  covered by `Firewall.ruleset_loads`.
- **`Daemon.compute`** is what `ownlab-daemon/src/network.rs` does. This is the
  one part of the model without vectors, since the Rust function needs a running
  daemon. It was compared by reading.
- **No two live instances have the same IPv6 address** (`World.Unique`). `Ipam`
  shows that the allocator doesn't give one out twice, but not that the daemon
  always tells it of every address in use.
- **Learned addresses are public.** `public_addresses` filters them before they
  are kept; that function isn't modelled.
- **No instance has a link-local address** (`World.Routable`): they are all from
  the host's `ipv6_prefix`.

## What is not covered

Reading policies from text, S3 (signatures, chunked bodies), the DNS server, who
on the tailnet may connect to what, the relay's own checks, storage and
databases, the daemon's reconciling, the web console and its sign-in, and the
virtual machine monitor.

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
