import Ownlab.Cidr
import Ownlab.Nft

/-!
# ownlab's ruleset (`Policy::build` in `ownlab-net/src/firewall.rs`)

The same rules in the same order as the Rust code. The proofs about them are in
`Ownlab.FirewallProofs`.
-/

namespace Ownlab.Firewall

open Nft

inductive Proto | tcp | udp
  deriving DecidableEq, Repr

def Proto.number : Proto → Nat
  | .tcp => 6
  | .udp => 17

/-- `src . dst . proto . port`. -/
structure Flow where
  src : Nat
  dst : Nat
  proto : Proto
  port : Nat
  deriving DecidableEq, Repr

/-- An egress rule for a range. -/
structure Range where
  src : Nat
  net : Cidr
  proto : Proto
  port : Nat
  deriving DecidableEq, Repr

/-- `src . proto . port`. -/
structure Service where
  src : Nat
  proto : Proto
  port : Nat
  deriving DecidableEq, Repr

structure HostRule where
  src : Nat
  pattern : List Char
  proto : Proto
  port : Nat
  deriving DecidableEq, Repr

structure Endpoint where
  tap : List Char
  ip : Nat
  ip6 : Option Nat
  deriving DecidableEq, Repr

structure Policy where
  endpoints : List Endpoint := []
  allow : List Flow := []
  allowAny : List (Nat × Nat) := []
  egress : List Range := []
  egressAny : List Service := []
  egress6 : List Range := []
  egressAny6 : List Service := []
  hosts : List HostRule := []
  s3Clients : List Nat := []
  tailnet : List Nat := []
  deriving Repr

/-! ## Names and addresses -/

def tapPrefix : List Char := ['t', 'i']
def tailnetIf : List Char := ['t', 'a', 'i', 'l', 's', 'c', 'a', 'l', 'e', '0']
def uplinkIf : List Char := ['o', 'w', 'n', 'l', 'a', 'b', '0']

def isTap (n : List Char) : Bool := tapPrefix.isPrefixOf n

def ip4 (a b c d : Nat) : Nat := a * 2 ^ 24 + b * 2 ^ 16 + c * 2 ^ 8 + d

/-- An IPv6 address from its first six and last two segments. -/
def ip6 (a b c d e f g h : Nat) : Nat :=
  a * 2 ^ 112 + b * 2 ^ 96 + c * 2 ^ 80 + d * 2 ^ 64 + e * 2 ^ 48 + f * 2 ^ 32 + g * 2 ^ 16 + h

def metadataIp : Nat := ip4 169 254 169 254
def s3Ip : Nat := ip4 169 254 169 253

/-- `NON_PUBLIC`. -/
def nonPublic : List Cidr :=
  [(ip4 0 0 0 0, 8), (ip4 10 0 0 0, 8), (ip4 100 64 0 0, 10), (ip4 127 0 0 0, 8),
   (ip4 169 254 0 0, 16), (ip4 172 16 0 0, 12), (ip4 192 0 0 0, 24),
   (ip4 192 168 0 0, 16), (ip4 198 18 0 0, 15), (ip4 224 0 0 0, 4),
   (ip4 240 0 0 0, 4)].map fun (a, len) => Cidr.ofNat 32 a len

/-- `NON_PUBLIC6`. -/
def nonPublic6 : List Cidr :=
  [(ip6 0 0 0 0 0 0 0 0, 128), (ip6 0 0 0 0 0 0 0 1, 128), (ip6 0 0 0 0 0 0xffff 0 0, 96),
   (ip6 0x100 0 0 0 0 0 0 0, 64), (ip6 0x2001 0xdb8 0 0 0 0 0 0, 32),
   (ip6 0x2002 0 0 0 0 0 0 0, 16), (ip6 0xfc00 0 0 0 0 0 0 0, 7),
   (ip6 0xfe80 0 0 0 0 0 0 0, 10), (ip6 0xfec0 0 0 0 0 0 0 0, 10),
   (ip6 0xff00 0 0 0 0 0 0 0, 8)].map fun (a, len) => Cidr.ofNat 128 a len

/-! ## Addresses learned from DNS -/

/-- `host_matches`: `*.example.com` matches the subdomains of `example.com`. -/
def hostMatches (pattern name : List Char) : Bool :=
  let pattern := ((pattern.reverse.dropWhile (· == '.')).reverse).map Char.toLower
  match pattern with
  | '*' :: '.' :: suffix =>
    suffix.isSuffixOf name && (name.take (name.length - suffix.length)).getLast? == some '.'
  | _ => pattern == name

/-- An answer an instance got: it asked for `name`, was told `dst`, and may use
that for `left` more milliseconds. -/
structure Answer where
  src : Nat
  family : Family
  dst : Nat
  name : List Char
  left : Nat
  deriving DecidableEq, Repr

/-- `Policy::ports`. -/
def Policy.ports (P : Policy) (src : Nat) (name : List Char) : List (Proto × Nat) :=
  (P.hosts.filter fun h => h.src == src && hostMatches h.pattern name).map fun h =>
    (h.proto, h.port)

/-- `Policy::ipv6_of`. -/
def Policy.ipv6Of (P : Policy) (ip : Nat) : Option Nat :=
  P.endpoints.findSome? fun e => if e.ip == ip then e.ip6 else none

/-- The flows an answer allows, by the hostname rules. An instance reaches IPv6
addresses from its own IPv6 address. -/
def Policy.answerFlows (P : Policy) (f : Family) (a : Answer) : List Flow :=
  if a.left == 0 || a.family != f then []
  else
    let src := match f with
      | .v4 => some a.src
      | .v6 => P.ipv6Of a.src
    match src with
    | none => []
    | some src => (P.ports a.src a.name).map fun (proto, port) => ⟨src, a.dst, proto, port⟩

def Flow.le (a b : Flow) : Bool :=
  let key (f : Flow) := [f.src, f.dst, f.proto.number, f.port]
  decide (key a ≤ key b)

/-- `Policy::learned_flows`: each flow once, until the last answer that allows it
expires. -/
def Policy.learned (P : Policy) (f : Family) (answers : List Answer) : List (Flow × Nat) :=
  let flows := ((answers.flatMap (P.answerFlows f)).eraseDups).mergeSort Flow.le
  flows.map fun flow =>
    (flow, ((answers.filter fun a => (P.answerFlows f a).contains flow).map (·.left)).foldl max 0)

/-! ## Sets, with the ids they get in the order they are made -/

def Flow.key (f : Flow) : List Value :=
  [.num f.src, .num f.dst, .num f.proto.number, .num f.port]

def Service.key (s : Service) : List Value := [.num s.src, .num s.proto.number, .num s.port]

/-- A range is the flows from its first address to its last. -/
def Range.element (w : Nat) (r : Range) : Element :=
  { key := Flow.key ⟨r.src, r.net.lo w, r.proto, r.port⟩
    stop := some (Flow.key ⟨r.src, r.net.hi w, r.proto, r.port⟩) }

/-- The ranges are for the same source, protocol, and port. -/
def Range.SameFlows (a b : Range) : Prop :=
  a.src = b.src ∧ a.proto = b.proto ∧ a.port = b.port

instance (a b : Range) : Decidable (a.SameFlows b) := inferInstanceAs (Decidable (_ ∧ _ ∧ _))

/-- `o` is a wider range for the same flows. -/
def Range.within (r o : Range) : Bool :=
  decide (o.SameFlows r) && Cidr.contains o.net r.net && o.net != r.net

/-- `outermost`: the ranges that aren't inside another one, each once.
`Ownlab.Loads` says why. -/
def outermost (ranges : List Range) : List Range :=
  (ranges.filter fun r => !ranges.any r.within).eraseDups

def flowKeys (ip : KeyType) : List KeyType := [ip, ip, .proto, .service]
def serviceKeys (ip : KeyType) : List KeyType := [ip, .proto, .service]

def boundaryElements (w : Nat) (nets : List Cidr) : List Element :=
  (Ranges.elements (2 ^ w - 1) (nets.map fun n => (n.lo w, n.hi w))).map fun (a, isEnd) =>
    { key := [.num a], intervalEnd := isEnd }

namespace Policy
variable (P : Policy)

def endpointsSet : Set :=
  { id := 1, name := "endpoints", keys := [.ifname, .ip4]
    elements := P.endpoints.map fun e => { key := [.name e.tap, .num e.ip] } }

def endpoints6Set : Set :=
  { id := 2, name := "endpoints6", keys := [.ifname, .ip6]
    elements := P.endpoints.filterMap fun e =>
      e.ip6.map fun ip6 => { key := [.name e.tap, .num ip6] } }

def instances6Set : Set :=
  { id := 3, name := "instances6", keys := [.ip6]
    elements := P.endpoints.filterMap fun e => e.ip6.map fun ip6 => { key := [.num ip6] } }

def allow6Set : Set :=
  { id := 4, name := "allow6", keys := flowKeys .ip6
    elements := P.allow.map fun f => { key := f.key } }

def allowAny6Set : Set :=
  { id := 5, name := "allow_any6", keys := [.ip6, .ip6]
    elements := P.allowAny.map fun (a, b) => { key := [.num a, .num b] } }

def s3ClientsSet : Set :=
  { id := 6, name := "s3_clients", keys := [.ip4]
    elements := P.s3Clients.map fun a => { key := [.num a] } }

def tailnet6Set : Set :=
  { id := 7, name := "tailnet6", keys := [.ip6]
    elements := P.tailnet.map fun a => { key := [.num a] } }

end Policy

/-- Flows with the tailnet the daemon has said yes to. Empty in a new ruleset;
`allow_tailnet` adds to it. -/
def connected6Set (connected : List Flow) : Set :=
  { id := 8, name := "connected6", keys := flowKeys .ip6, timeout := true
    elements := connected.map fun f => { key := f.key } }

namespace Policy
variable (P : Policy)

def egress4Set : Set :=
  { id := 9, name := "egress4", keys := flowKeys .ip4, interval := true
    elements := (outermost P.egress).map (Range.element 32) }

def egress6Set : Set :=
  { id := 10, name := "egress6", keys := flowKeys .ip6, interval := true
    elements := (outermost P.egress6).map (Range.element 128) }

def learned4Set (answers : List Answer) : Set :=
  { id := 11, name := "egress_dns4", keys := flowKeys .ip4, timeout := true
    elements := (P.learned .v4 answers).map fun (f, ms) => { key := f.key, timeout := some ms } }

def learned6Set (answers : List Answer) : Set :=
  { id := 12, name := "egress_dns6", keys := flowKeys .ip6, timeout := true
    elements := (P.learned .v6 answers).map fun (f, ms) => { key := f.key, timeout := some ms } }

def egressAny4Set : Set :=
  { id := 13, name := "egress_any4", keys := serviceKeys .ip4
    elements := P.egressAny.map fun s => { key := s.key } }

def egressAny6Set : Set :=
  { id := 14, name := "egress_any6", keys := serviceKeys .ip6
    elements := P.egressAny6.map fun s => { key := s.key } }

def Service.le (a b : Service) : Bool :=
  let key (s : Service) := [s.src, s.proto.number, s.port]
  decide (key a ≤ key b)

/-- Who has a hostname rule for a port, whatever the name. -/
def hostServices : List Service :=
  ((P.hosts.map fun h => ⟨h.src, h.proto, h.port⟩).eraseDups).mergeSort Service.le

def hosts4Set : Set :=
  { id := 15, name := "egress_hosts4", keys := serviceKeys .ip4
    elements := P.hostServices.map fun s => { key := s.key } }

def hosts6Set : Set :=
  { id := 16, name := "egress_hosts6", keys := serviceKeys .ip6
    elements := P.hostServices.filterMap fun s =>
      (P.ipv6Of s.src).map fun src => { key := Service.key { s with src } } }

end Policy

def anonymous (id : Nat) (keys : List KeyType) (elements : List Element) : Set :=
  { id, name := "__set%d", keys, anonymous := true, elements }

def numbers (id : Nat) (key : KeyType) (ns : List Nat) : Set :=
  anonymous id [key] (ns.map fun n => { key := [.num n] })

def nonPublic4Set : Set :=
  { anonymous 17 [.ip4] (boundaryElements 32 nonPublic) with interval := true }

def nonPublic6Set : Set :=
  { anonymous 18 [.ip6] (boundaryElements 128 nonPublic6) with interval := true }

/-- Router and neighbor solicitations and advertisements. -/
def ndpTypes : List Nat := [133, 134, 135, 136]

def ndpSet : Set := numbers 19 .icmpType ndpTypes

/-- `NDP_SOURCES`: no address, and link-local ones. -/
def ndpSources : List Cidr := [Cidr.ofNat 128 0 128, Cidr.ofNat 128 (ip6 0xfe80 0 0 0 0 0 0 0) 10]

def ndpSourcesSet : Set :=
  { anonymous 20 [.ip6] (boundaryElements 128 ndpSources) with interval := true }

def tcpUdpSet (id : Nat) : Set := numbers id .proto [6, 17]
def servicesSet : Set := numbers 22 .ip4 [metadataIp, s3Ip]
def icmp6Set : Set := numbers 24 .icmpType (128 :: ndpTypes)

/-! ## Chains -/

def fromTap : Match := .iif (.pre tapPrefix)
def toTap : Match := .oif (.pre tapPrefix)
def flow4 : List Field := [.src4, .dst4, .l4proto, .dport]
def flow6 : List Field := [.src6, .dst6, .l4proto, .dport]

/-- Anti-spoofing. Its policy is to accept. -/
def prerouting (P : Policy) : List Rule :=
  [⟨[fromTap, .icmp6TypeIn ndpSet, .lookup [.src6] ndpSourcesSet false], .accept⟩,
   ⟨[fromTap, .lookup [.iif, .src6] P.endpoints6Set true], .drop⟩,
   ⟨[fromTap, .ethertypeIpv4, .lookup [.iif, .src4] P.endpointsSet true], .drop⟩]

/-- Traffic to the daemon. Its policy is to accept, but the last rule drops. -/
def input (P : Policy) : List Rule :=
  [⟨[.iif (.is tailnetIf), .ctState [.established, .related]], .accept⟩,
   ⟨[.iif (.is tailnetIf), .lookup [.l4proto] (tcpUdpSet 21) false, .dport 53], .accept⟩,
   ⟨[.iif (.is tailnetIf), .icmpEchoRequest], .accept⟩,
   ⟨[.iif (.is tailnetIf), .count], .drop⟩,
   ⟨[.iif (.notPre tapPrefix)], .accept⟩,
   ⟨[.ctState [.established, .related]], .accept⟩,
   ⟨[.dest4 metadataIp, .l4proto 6, .dport 80], .accept⟩,
   ⟨[.dest4 s3Ip, .l4proto 6, .dport 80, .lookup [.src4] P.s3ClientsSet false], .accept⟩,
   ⟨[.lookup [.dst4] servicesSet true, .lookup [.l4proto] (tcpUdpSet 23) false, .dport 53],
     .accept⟩,
   ⟨[.icmpEchoRequest], .accept⟩,
   ⟨[.icmp6TypeIn icmp6Set], .accept⟩,
   ⟨[.count], .drop⟩]

/-- Marks held packets that were refused. -/
def refusedMark : Nat := 1

/-- The rules for connections with the tailnet, one way. -/
def tailnetRules (packets : List Match) (connected : List Flow) (l4 queue : Nat) : List Rule :=
  under packets
    [⟨[.marked refusedMark, .l4proto 6, .count], .tcpReset⟩,
     ⟨[.marked refusedMark, .count], .adminProhibited⟩,
     ⟨[.lookup flow6 (connected6Set connected) false], .accept⟩,
     ⟨[.lookup [.l4proto] (tcpUdpSet l4) false, .count], .queue queue⟩]

/-- The rules for what leaves through the uplink, of one family. -/
def egressRules (flow : List Field) (src dst : Field) (ranges learned any hosts nonPublic : Set) :
    List Rule :=
  under [fromTap, .oif (.is uplinkIf)]
    [⟨[.lookup flow ranges false], .accept⟩,
     ⟨[.lookup flow learned false], .accept⟩,
     ⟨[.lookup [dst] nonPublic true, .lookup [src, .l4proto, .dport] any false], .accept⟩,
     ⟨[.ctState [.established], .lookup [src, .l4proto, .dport] hosts false], .accept⟩]

/-- What the ruleset depends on besides the policy, and changes as it is used. -/
structure Runtime where
  answers : List Answer := []
  connected : List Flow := []
  deriving Repr

/-- Routed traffic: between instances, with the tailnet, and out. Its policy is
to drop. -/
def forward (P : Policy) (D : Runtime) : List Rule :=
  [⟨[.ctState [.related]], .accept⟩,
   ⟨[.ctState [.established], .ctReply], .accept⟩,
   ⟨[.ctState [.invalid]], .drop⟩,
   ⟨[fromTap, toTap, .lookup flow6 P.allow6Set false], .accept⟩,
   ⟨[fromTap, toTap, .lookup [.src6, .dst6] P.allowAny6Set false], .accept⟩] ++
  tailnetRules [.iif (.is tailnetIf), toTap, .lookup [.dst6] P.tailnet6Set false] D.connected 25 1 ++
  tailnetRules [fromTap, .oif (.is tailnetIf), .ipv6] D.connected 26 2 ++
  egressRules flow4 .src4 .dst4 P.egress4Set (P.learned4Set D.answers) P.egressAny4Set
    P.hosts4Set nonPublic4Set ++
  egressRules flow6 .src6 .dst6 P.egress6Set (P.learned6Set D.answers) P.egressAny6Set
    P.hosts6Set nonPublic6Set ++
  [⟨[fromTap, .l4proto 6, .count], .tcpReset⟩,
   ⟨[fromTap, .count], .adminProhibited⟩,
   ⟨[.count], .drop⟩]

def postrouting (P : Policy) : List Rule :=
  [⟨[.oif (.is tailnetIf), .lookup [.src6] P.instances6Set false], .masquerade⟩]

/-! ## What the kernel does with a packet -/

def runPrerouting (P : Policy) (p : Packet) : Verdict := run .accept p (prerouting P)
def runInput (P : Policy) (p : Packet) : Verdict := run .accept p (input P)
def runForward (P : Policy) (D : Runtime) (p : Packet) : Verdict := run .drop p (forward P D)

/-! ## The messages that load it, in order -/

inductive Hook | prerouting | input | forward | postrouting
  deriving DecidableEq, Repr

inductive Message
  | set (s : Set)
  | chain (name : String) (hook : Hook) (priority : Int) (accept nat : Bool)
  | rule (chain : String) (r : Rule)
  deriving Repr

def messages (P : Policy) (D : Runtime) : List Message :=
  let fwd := forward P D
  [.set P.endpointsSet, .set P.endpoints6Set, .set P.instances6Set, .set P.allow6Set,
   .set P.allowAny6Set, .set P.s3ClientsSet, .set P.tailnet6Set, .set (connected6Set D.connected),
   .set P.egress4Set, .set P.egress6Set, .set (P.learned4Set D.answers),
   .set (P.learned6Set D.answers), .set P.egressAny4Set, .set P.egressAny6Set,
   .set P.hosts4Set, .set P.hosts6Set, .set nonPublic4Set, .set nonPublic6Set,
   .chain "prerouting" .prerouting (-300) true false, .set ndpSet,
   .set ndpSourcesSet] ++
  (prerouting P).map (.rule "prerouting") ++
  -- An anonymous set comes right before the rule it is for.
  [.chain "input" .input 0 true false] ++
  ((input P).take 1).map (.rule "input") ++ [.set (tcpUdpSet 21)] ++
  (((input P).drop 1).take 7).map (.rule "input") ++ [.set servicesSet, .set (tcpUdpSet 23)] ++
  (((input P).drop 8).take 2).map (.rule "input") ++ [.set icmp6Set] ++
  ((input P).drop 10).map (.rule "input") ++
  [.chain "forward" .forward 0 false false] ++
  (fwd.take 8).map (.rule "forward") ++ [.set (tcpUdpSet 25)] ++
  ((fwd.drop 8).take 4).map (.rule "forward") ++ [.set (tcpUdpSet 26)] ++
  (fwd.drop 12).map (.rule "forward") ++
  [.chain "postrouting" .postrouting 100 true true] ++
  (postrouting P).map (.rule "postrouting")

end Ownlab.Firewall
