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
- **The ruleset is loaded.** See the first finding.
- **`Daemon.compute`** is what `ownlab-daemon/src/network.rs` does. This is the
  one part of the model without vectors, since the Rust function needs a running
  daemon. It was compared by reading.
- **No two live instances have the same IPv6 address** (`World.Unique`). `Ipam`
  shows that the allocator doesn't give one out twice, but not that the daemon
  always tells it of every address in use.
- **Learned addresses are public.** `public_addresses` filters them before they
  are kept; that function isn't modelled.
- For `isolation`, **the packet isn't neighbor discovery**. See the second
  finding.

## What is not covered

Reading policies from text, S3 (signatures, chunked bodies), the DNS server, who
on the tailnet may connect to what, the relay's own checks, storage and
databases, the daemon's reconciling, the web console and its sign-in, and the
virtual machine monitor.

## Findings

Neither is fixed in the Rust code yet; the model describes it as it is.

**One range inside another keeps the whole ruleset from loading**
(`Firewall.nested_ranges_fail`). `nf_tables` refuses a range in `egress4` or
`egress6` that comes after one it lies within, for the same source, protocol, and
port. This was confirmed with Linux 6.18. A policy such as

```
worker -> internet: 1.0.0.0/8:443, 1.2.0.0/16:443
```

is valid, but the transaction fails, so the firewall stays as it was, for all
projects: new instances get no access, and access that was taken away remains.
Leaving out ranges that lie within others fixes it: `Firewall.outermost_loads`
shows that what remains loads, and `Firewall.outermost_same` that it allows the
same packets.

**Neighbor discovery isn't held to its source address**
(`Firewall.ndp_spoofing`). The first `prerouting` rule accepts ICMPv6 types 133 to
136 from any source, not only the link-local and unspecified ones its comment
speaks of. Where a policy lets `a` reach `b` on any port, any instance that
knows their addresses, of any project, can send `b` such packets as if from `a`.
They have been routed, so `b` must ignore them as neighbor discovery; what
remains is a way to send `b` data it shouldn't get. This follows from the model
and wasn't tried with real packets. Matching the source address in that rule
fixes it.
