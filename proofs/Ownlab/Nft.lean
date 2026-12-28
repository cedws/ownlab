import Ownlab.Ranges

/-!
# The part of `nf_tables` ownlab uses

What `ownlab-nft` can say (sets, matches, verdicts), and what the kernel does
with it: a rule applies if all its matches hold, the first rule that applies
decides, and the chain's policy decides if none does.

This file is the trusted reading of the kernel. That the Rust code sends the
kernel these very rules is checked by the test vectors (`Ownlab.Wire`).
-/

namespace Ownlab.Nft

inductive Family | v4 | v6
  deriving DecidableEq, Repr

/-- A packet's place in its connection. -/
inductive CtState | new | established | related | invalid | untracked
  deriving DecidableEq, Repr

/-- What rules can see of a packet. Addresses are numbers. -/
structure Packet where
  iif : List Char
  oif : List Char
  family : Family
  src : Nat
  dst : Nat
  /-- The layer 4 protocol's number: TCP is 6, UDP 17, `ICMPv6` 58. -/
  l4 : Nat
  dport : Nat
  /-- The first byte of the layer 4 header, an ICMP message's type. -/
  icmpType : Nat
  ct : CtState
  /-- It comes from the side that didn't open the connection. -/
  reply : Bool
  mark : Nat
  deriving Repr

/-! ## Sets -/

inductive KeyType | ifname | ip4 | ip6 | proto | service | icmpType
  deriving DecidableEq, Repr

inductive Value
  | name (n : List Char)
  | num (n : Nat)
  deriving DecidableEq, Repr

structure Element where
  key : List Value
  /-- The last key of a range, in a set of ranges with concatenated keys. -/
  stop : Option (List Value) := none
  intervalEnd : Bool := false
  /-- Milliseconds. -/
  timeout : Option Nat := none
  deriving DecidableEq, Repr

structure Set where
  id : Nat
  name : String
  keys : List KeyType
  interval : Bool := false
  timeout : Bool := false
  anonymous : Bool := false
  elements : List Element
  deriving Repr

/-- Ranges over concatenated keys hold field by field. -/
def within : List Value → List Value → List Value → Bool
  | [], [], [] => true
  | .num a :: as, .num b :: bs, .num x :: xs => a ≤ x && x ≤ b && within as bs xs
  | _, _, _ => false

def Element.has (e : Element) (key : List Value) : Bool :=
  match e.stop with
  | none => e.key == key
  | some stop => within e.key stop key

/-- The element of a set of plain ranges, as a boundary. -/
def Element.boundary? (e : Element) : Option Ranges.Boundary :=
  match e.key with
  | [.num a] => some (a, e.intervalEnd)
  | _ => none

def Set.has (s : Set) (key : List Value) : Bool :=
  if s.interval && s.keys.length == 1 then
    match key with
    | [.num x] => Ranges.lookup x (s.elements.filterMap (·.boundary?))
    | _ => false
  else s.elements.any (·.has key)

/-! ## Rules -/

inductive Field
  | iif | oif | src4 | dst4 | src6 | dst6 | l4proto | dport
  deriving DecidableEq, Repr

/-- The family a field is only there for. Rules check it before they read the
field (`nfproto`), so for other packets they don't apply. -/
def Field.family : Field → Option Family
  | .src4 | .dst4 => some .v4
  | .src6 | .dst6 => some .v6
  | _ => none

def Field.load (p : Packet) : Field → Value
  | .iif => .name p.iif
  | .oif => .name p.oif
  | .src4 | .src6 => .num p.src
  | .dst4 | .dst6 => .num p.dst
  | .l4proto => .num p.l4
  | .dport => .num p.dport

inductive Interface
  | is (n : List Char)
  | pre (n : List Char)
  | notPre (n : List Char)
  deriving DecidableEq, Repr

def Interface.holds (n : List Char) : Interface → Bool
  | .is m => n == m
  | .pre m => m.isPrefixOf n
  | .notPre m => !m.isPrefixOf n

inductive Match
  | iif (i : Interface)
  | oif (i : Interface)
  | ipv6
  | ethertypeIpv4
  /-- `ct state`, any of the listed ones. -/
  | ctState (states : List CtState)
  | ctReply
  | l4proto (n : Nat)
  | dport (n : Nat)
  | dest4 (ip : Nat)
  | icmpEchoRequest
  | icmp6TypeIn (s : Set)
  | marked (n : Nat)
  | lookup (fields : List Field) (s : Set) (invert : Bool)
  /-- Not a match: it counts the packet, and always holds. -/
  | count
  deriving Repr

def Match.holds (p : Packet) : Match → Bool
  | .iif i => i.holds p.iif
  | .oif i => i.holds p.oif
  | .ipv6 => p.family == .v6
  | .ethertypeIpv4 => p.family == .v4
  | .ctState states => states.contains p.ct
  | .ctReply => p.reply
  | .l4proto n => p.l4 == n
  | .dport n => p.dport == n
  | .dest4 ip => p.family == .v4 && p.dst == ip
  | .icmpEchoRequest => p.family == .v4 && p.l4 == 1 && p.icmpType == 8
  | .icmp6TypeIn s => p.family == .v6 && p.l4 == 58 && s.has [.num p.icmpType]
  | .marked n => p.mark == n
  | .lookup fields s invert =>
    fields.all (fun f => f.family.all (· == p.family)) && (s.has (fields.map (·.load p)) != invert)
  | .count => true

inductive Verdict
  | accept
  | drop
  | tcpReset
  | adminProhibited
  /-- Held until the daemon decides (`ownlab_net::tailnet`). -/
  | queue (n : Nat)
  | masquerade
  deriving DecidableEq, Repr

structure Rule where
  conds : List Match
  verdict : Verdict
  deriving Repr

/-- What a chain with these rules and this policy does with a packet. -/
def run (policy : Verdict) (p : Packet) : List Rule → Verdict
  | [] => policy
  | r :: rest => if r.conds.all (·.holds p) then r.verdict else run policy p rest

/-- Rules that all start with the same matches. -/
def under (pre : List Match) (rules : List Rule) : List Rule :=
  rules.map fun r => { r with conds := pre ++ r.conds }

theorem run_cons {policy : Verdict} {p : Packet} {r : Rule} {rest : List Rule} :
    run policy p (r :: rest) =
      if r.conds.all (·.holds p) then r.verdict else run policy p rest := rfl

theorem run_append {policy : Verdict} {p : Packet} {a b : List Rule} :
    run policy p (a ++ b) = run (run policy p b) p a := by
  induction a with
  | nil => rfl
  | cons r a ih => simp only [List.cons_append, run_cons, ih]

theorem run_under {policy : Verdict} {p : Packet} {pre : List Match} {rules : List Rule} :
    run policy p (under pre rules) =
      if pre.all (·.holds p) then run policy p rules else policy := by
  induction rules with
  | nil => simp [under, run]
  | cons r rules ih =>
    simp only [under, List.map_cons, run_cons, List.all_append] at ih ⊢
    rw [ih]
    cases pre.all (·.holds p) <;> simp

end Ownlab.Nft
