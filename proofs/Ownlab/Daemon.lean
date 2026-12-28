import Ownlab.FirewallProofs
import Ownlab.Learned
import Ownlab.Policy

/-!
# From projects to the firewall (`ownlab-daemon/src/network.rs`, `policy.rs`)

`compute` turns the running instances and their projects' policies into the
firewall's policy. The theorems at the end are about the whole way: from the text
of a project's policy to whether the kernel forwards a packet.

`plan` in the Rust code is checked against `World.compute`, but for the ports it
publishes on the host, which aren't modelled.
-/

namespace Ownlab.Daemon

open Firewall (isTap uplinkIf nonPublic nonPublic6 LinkLocal runPrerouting runForward
  WellFormed Proto)
open Nft (Packet)
open Policy (Name)

/-- An instance's interface on one network. -/
structure Attachment where
  network : Name
  tap : List Char
  ip : Nat
  ip6 : Option Nat
  deriving DecidableEq, Repr

structure Instance where
  project : Name
  workload : Name
  nets : List Attachment
  /-- Its workload was deleted: it is stopping, and belongs to no workload, even
  one made since under the same name. -/
  orphaned : Bool := false
  deriving DecidableEq, Repr

inductive EgressTarget
  | host (pattern : List Char)
  | range4 (net : Cidr)
  | range6 (net : Cidr)
  | any
  deriving DecidableEq, Repr

structure EgressRule where
  target : EgressTarget
  proto : Proto
  port : Nat
  deriving DecidableEq, Repr

structure Project where
  rules : List Policy.Rule
  /-- Its workloads and databases. -/
  workloads : List Name
  buckets : List Name := []

structure World where
  /-- The live instances. -/
  live : List Instance
  projects : Name → Option Project
  /-- A database being restored is cut off from everyone but the daemon. -/
  restoring : Instance → Bool
  /-- What an egress rule's text says. -/
  egress : Policy.EgressText → EgressRule

/-- It is an instance of one of the project's workloads. -/
def Instance.Of (i : Instance) (p : Project) : Prop := i.orphaned = false ∧ i.workload ∈ p.workloads

instance : Decidable (Instance.Of i p) := inferInstanceAs (Decidable (_ ∧ _))

/-- What an instance's workload may do (`derive`); nothing once it is gone. -/
def World.effective (W : World) (i : Instance) : Option Policy.Effective :=
  match W.projects i.project with
  | some p => if i.Of p then
      let e := Policy.effective p.rules p.workloads i.workload
      some { e with buckets := e.buckets.filter (p.buckets.contains ·.bucket) }
    else none
  | none => none

/-- The addresses a connection from `i` to `to` may be between: on networks both
are on. -/
def between (i to : Instance) : List (Nat × Nat) :=
  i.nets.filterMap fun a =>
    match a.ip6, (to.nets.find? (·.network == a.network)).bind (·.ip6) with
    | some src, some dst => some (src, dst)
    | _, _ => none

/-- An instance's flows: source, destination, and port. -/
def World.flows (W : World) (i : Instance) : List (Nat × Nat × Option Policy.Port) :=
  match W.effective i with
  | none => []
  | some e => e.flows.flatMap fun f =>
    (W.live.filter fun o =>
      !o.orphaned && o.project == i.project && o.workload == f.to && !W.restoring o).flatMap fun o =>
        (between i o).map fun (src, dst) => (src, dst, f.port)

def World.ranges4 (W : World) (i : Instance) : List Firewall.Range :=
  match W.effective i with
  | none => []
  | some e => e.egress.flatMap fun t => i.nets.flatMap fun a =>
    match (W.egress t).target with
    | .range4 net => (Cidr.publicPart nonPublic 32 net).map fun part =>
        ⟨a.ip, part, (W.egress t).proto, (W.egress t).port⟩
    | _ => []

def World.ranges6 (W : World) (i : Instance) : List Firewall.Range :=
  match W.effective i with
  | none => []
  | some e => e.egress.flatMap fun t => (i.nets.filterMap (·.ip6)).flatMap fun ip6 =>
    match (W.egress t).target with
    | .range6 net => (Cidr.publicPart nonPublic6 128 net).map fun part =>
        ⟨ip6, part, (W.egress t).proto, (W.egress t).port⟩
    | _ => []

def World.services (W : World) (i : Instance) (addresses : List Nat) : List Firewall.Service :=
  match W.effective i with
  | none => []
  | some e => e.egress.flatMap fun t => addresses.flatMap fun ip =>
    match (W.egress t).target with
    | .any => [⟨ip, (W.egress t).proto, (W.egress t).port⟩]
    | _ => []

def World.hosts (W : World) (i : Instance) : List Firewall.HostRule :=
  match W.effective i with
  | none => []
  | some e => e.egress.flatMap fun t => i.nets.flatMap fun a =>
    match (W.egress t).target with
    | .host h => [⟨a.ip, h, (W.egress t).proto, (W.egress t).port⟩]
    | _ => []

/-- `compute`. -/
def World.compute (W : World) : Firewall.Policy where
  endpoints := W.live.flatMap fun i => i.nets.map fun a => ⟨a.tap, a.ip, a.ip6⟩
  allow := (W.live.flatMap W.flows).filterMap fun (src, dst, port) =>
    port.map fun p => ⟨src, dst, p.proto, p.port⟩
  allowAny := (W.live.flatMap W.flows).filterMap fun (src, dst, port) =>
    match port with
    | none => some (src, dst)
    | some _ => none
  egress := W.live.flatMap W.ranges4
  egressAny := W.live.flatMap fun i => W.services i (i.nets.map (·.ip))
  egress6 := W.live.flatMap W.ranges6
  egressAny6 := W.live.flatMap fun i => W.services i (i.nets.filterMap (·.ip6))
  hosts := W.live.flatMap W.hosts
  s3Clients := W.live.flatMap fun i =>
    match W.effective i with
    | some e => if e.buckets.isEmpty then [] else i.nets.map (·.ip)
    | none => []
  tailnet := W.live.flatMap fun i =>
    if (W.effective i).isSome && !W.restoring i then i.nets.filterMap (·.ip6) else []

/-! ## What instances and addresses are to each other -/

/-- `a` is one of the instance's IPv6 addresses. -/
def Instance.Has6 (i : Instance) (a : Nat) : Prop := ∃ n ∈ i.nets, n.ip6 = some a

/-- No two live instances share an IPv6 address. `Ownlab.Ipam` is why: an
instance gets addresses no other one has (`allocate_sound`, on networks that don't
overlap), and different IPv4 addresses make different IPv6 ones
(`address6_inj`). -/
def World.Unique (W : World) : Prop :=
  ∀ i ∈ W.live, ∀ j ∈ W.live, ∀ a, i.Has6 a → j.Has6 a → i = j

/-- No instance's address is link-local, or none at all: they are all from
`ipv6_prefix`. -/
def World.Routable (W : World) : Prop := ∀ i ∈ W.live, ∀ a, i.Has6 a → ¬ LinkLocal a

/-- The packet's port, as rules write it. -/
def IsPort (p : Packet) : Option Policy.Port → Prop
  | none => True
  | some q => p.l4 = q.proto.number ∧ p.dport = q.port

/-- A line of the project's policy lets `a` make the packet's connection to `b`. -/
def World.Permits (W : World) (a b : Instance) (p : Packet) : Prop :=
  a.project = b.project ∧ W.restoring b = false ∧
    ∃ P, W.projects a.project = some P ∧ a.Of P ∧ b.Of P ∧
      ∃ r ∈ P.rules, ∃ port, r.Permits P.workloads a.workload b.workload port ∧ IsPort p port

theorem mem_flows {W : World} {i : Instance} {src dst : Nat} {port : Option Policy.Port} :
    (src, dst, port) ∈ W.flows i ↔
      ∃ P, W.projects i.project = some P ∧ i.Of P ∧
        ∃ o ∈ W.live, o.project = i.project ∧ W.restoring o = false ∧ (src, dst) ∈ between i o ∧
          o.Of P ∧
          ∃ r ∈ P.rules, r.Permits P.workloads i.workload o.workload port := by
  unfold World.flows World.effective
  cases hP : W.projects i.project with
  | none => simp
  | some P =>
    simp only [Option.some.injEq, exists_eq_left']
    by_cases hw : i.Of P
    · simp only [hw, ↓reduceIte, List.mem_flatMap, List.mem_filter, List.mem_map, Prod.exists,
        Prod.mk.injEq, Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true', true_and]
      constructor
      · rintro ⟨f, hf, o, ⟨ho, ⟨⟨hn, hp⟩, hto⟩, hr⟩, s, d, hb, rfl, rfl, rfl⟩
        obtain ⟨h1, h2⟩ := Policy.effective_flows.mp hf
        exact ⟨o, ho, hp, hr, hb, ⟨hn, hto ▸ h1⟩, hto ▸ h2⟩
      · rintro ⟨o, ho, hp, hr, hb, ⟨hn, hin⟩, hex⟩
        exact ⟨⟨o.workload, port⟩, Policy.effective_flows.mpr ⟨hin, hex⟩, o, ⟨ho, ⟨⟨hn, hp⟩, rfl⟩, hr⟩,
          src, dst, hb, rfl, rfl, rfl⟩
    · simp [hw]

theorem between_has {i o : Instance} {src dst : Nat} (h : (src, dst) ∈ between i o) :
    i.Has6 src ∧ o.Has6 dst := by
  unfold between at h
  obtain ⟨a, ha, h⟩ := List.mem_filterMap.mp h
  split at h
  · rename_i s d hs hd
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    obtain ⟨b, hb, hb6⟩ := Option.bind_eq_some_iff.mp hd
    exact ⟨⟨a, ha, hs⟩, ⟨b, List.mem_of_find?_eq_some hb, hb6⟩⟩
  · simp at h

/-- The firewall's east-west permissions are the instances' flows. -/
theorem compute_allows {W : World} {p : Packet} :
    ((∃ f ∈ W.compute.allow, f.Is p) ∨ (p.src, p.dst) ∈ W.compute.allowAny) ↔
      ∃ i ∈ W.live, ∃ port, (p.src, p.dst, port) ∈ W.flows i ∧ IsPort p port := by
  simp only [World.compute, List.mem_filterMap, List.mem_flatMap, Option.map_eq_some_iff,
    Prod.exists]
  constructor
  · rintro (⟨f, ⟨s, d, port, ⟨i, hi, hm⟩, q, rfl, rfl⟩, hf⟩ | ⟨s, d, port, ⟨i, hi, hm⟩, h⟩)
    · obtain ⟨h1, h2, h3, h4⟩ := hf
      exact ⟨i, hi, some q, by simp only at h1 h2; rw [h1, h2]; exact hm, h3, h4⟩
    · cases port with
      | none => simp at h; obtain ⟨rfl, rfl⟩ := h; exact ⟨i, hi, none, hm, trivial⟩
      | some _ => simp at h
  · rintro ⟨i, hi, port, hm, hp⟩
    cases port with
    | none => exact .inr ⟨_, _, none, ⟨i, hi, hm⟩, rfl⟩
    | some q => exact .inl ⟨_, ⟨_, _, some q, ⟨i, hi, hm⟩, q, rfl, rfl⟩, rfl, rfl, hp.1, hp.2⟩

/-! ## End to end -/

section
variable {W : World} {D : Firewall.Runtime} {p : Packet}

/-- **Isolation.** If a packet an instance sends to open a connection reaches
another instance, then its sender really is the instance at the source address,
both are of one project, and a line of that project's policy permits the
connection. -/
theorem isolation (hu : W.Unique) (hl : W.Routable) (hwf : WellFormed W.compute p) (hct : p.ct = .new)
    (hi : isTap p.iif) (ho : isTap p.oif)
    (hpre : runPrerouting W.compute p = .accept) (hfwd : runForward W.compute D p = .accept) :
    ∃ a ∈ W.live, ∃ b ∈ W.live, (∃ n ∈ a.nets, n.tap = p.iif ∧ n.ip6 = some p.src) ∧
      b.Has6 p.dst ∧ W.Permits a b p := by
  obtain ⟨_, _, hf, hallow⟩ := (Firewall.forward_east_west hwf hct hi ho).mp hfwd
  obtain ⟨a, ha, port, hm, hport⟩ := compute_allows.mp hallow
  obtain ⟨P, hP, haw, b, hb, hproj, hrest, hbt, hbw, r, hr, hper⟩ := mem_flows.mp hm
  obtain ⟨hsrc, hdst⟩ := between_has hbt
  -- Whoever sent it has the source address, and only `a` does.
  obtain ⟨e, he, htap, hip⟩ := (Firewall.prerouting_source hwf hi hpre).resolve_left
    fun h => hl a ha _ hsrc h.2
  simp only [hf] at hip
  simp only [World.compute, List.mem_flatMap, List.mem_map] at he
  obtain ⟨a', ha', n, hn', rfl⟩ := he
  obtain rfl := hu a ha a' ha' p.src hsrc ⟨n, hn', hip⟩
  exact ⟨a, ha, b, hb, ⟨n, hn', htap, hip⟩, hdst, hproj.symm, hrest, P, hP, haw, hbw, r, hr, port,
    hper, hport⟩

/-- **Projects can't reach each other.** -/
theorem projects_isolated (hu : W.Unique) (hl : W.Routable) (hwf : WellFormed W.compute p) (hct : p.ct = .new)
    (hi : isTap p.iif) (ho : isTap p.oif)
    (hpre : runPrerouting W.compute p = .accept)
    {a b : Instance} (ha : a ∈ W.live) (hb : b ∈ W.live) (hsrc : a.Has6 p.src)
    (hdst : b.Has6 p.dst) (hab : a.project ≠ b.project) :
    runForward W.compute D p ≠ .accept := by
  intro hfwd
  obtain ⟨a', ha', b', hb', ⟨n, hn', _, h6⟩, hdst', hper⟩ := isolation hu hl hwf hct hi ho hpre hfwd
  obtain rfl := hu a ha a' ha' _ hsrc ⟨n, hn', h6⟩
  obtain rfl := hu b hb b' hb' _ hdst hdst'
  exact hab hper.1

/-- **What the policy permits works**: on a network both instances are on, a
permitted connection is forwarded. -/
theorem permitted (hwf : WellFormed W.compute p) (hct : p.ct = .new)
    (hi : isTap p.iif) (ho : isTap p.oif) (hf : p.family = .v6)
    {a b : Instance} (ha : a ∈ W.live) (hb : b ∈ W.live)
    (hab : (p.src, p.dst) ∈ between a b) (hper : W.Permits a b p) :
    runForward W.compute D p = .accept := by
  obtain ⟨hproj, hrest, P, hP, haw, hbw, r, hr, port, hrp, hport⟩ := hper
  exact (Firewall.forward_east_west hwf hct hi ho).mpr ⟨hi, ho, hf, compute_allows.mpr
    ⟨a, ha, port, mem_flows.mpr ⟨P, hP, haw, b, hb, hproj.symm, hrest, hab, hbw, r, hr, hrp⟩,
      hport⟩⟩

/-- **The host's LAN and tailnet stay out of reach** unless a line of the policy
names a range inside a non-public one, and the destination is in it. (IPv4;
IPv6 is the same with `ranges6`.) -/
theorem lan_unreachable (hwf : WellFormed W.compute p) (hct : p.ct = .new)
    (ho : p.oif = uplinkIf) (hf : p.family = .v4) (hp : ¬ Firewall.Public .v4 p.dst)
    (hlearned : ∃ limit log known kernel now, Learned.Reachable limit log known kernel ∧
      D.answers = kernel.map (Learned.Entry.answer now))
    (hranges : ∀ t net, (W.egress t).target = .range4 net → net.length ≤ 32)
    (hacc : runForward W.compute D p = .accept) :
    ∃ i ∈ W.live, ∃ P, W.projects i.project = some P ∧ i.Of P ∧
      (∃ n ∈ i.nets, n.ip = p.src) ∧
      ∃ r ∈ P.rules, r.src.Has P.workloads i.workload ∧
        ∃ ts, r.dst = .internet ts ∧ ∃ t ∈ ts, ∃ net, (W.egress t).target = .range4 net ∧
          net <+: Bits.ofNat 32 p.dst ∧ (∃ n ∈ nonPublic, n <+: net) ∧
          p.l4 = (W.egress t).proto.number ∧ p.dport = (W.egress t).port := by
  obtain ⟨rg, hrg, hsrc, hnet, hproto, hport⟩ :=
    Firewall.forward_not_public hwf hct ho (by rw [hf]; exact hp) (by
      obtain ⟨_, _, _, _, _, h, he⟩ := hlearned
      exact fun a ha => (Learned.opened h (he ▸ ha)).1) hacc
  rw [hf] at hrg hnet
  simp only [Firewall.Policy.ranges, World.compute, List.mem_flatMap] at hrg
  obtain ⟨i, hi, hrg⟩ := hrg
  unfold World.ranges4 World.effective at hrg
  cases hP : W.projects i.project with
  | none => simp [hP] at hrg
  | some P =>
    simp only [hP] at hrg
    by_cases hw : i.Of P
    · simp only [hw, ↓reduceIte, List.mem_flatMap] at hrg
      obtain ⟨t, ht, n, hn, hrg⟩ := hrg
      split at hrg
      · rename_i net hnetT
        obtain ⟨part, hpart, rfl⟩ := List.mem_map.mp hrg
        obtain ⟨r, hr, hhas, ts, hts, htm⟩ := Policy.effective_egress.mp ht
        have hin : net <+: Bits.ofNat 32 p.dst := (Cidr.publicPart_inside hpart).trans hnet
        -- Unless the range is inside a non-public one, its parts are public.
        have hexp : ∃ n ∈ nonPublic, n <+: net := by
          refine Classical.byContradiction fun hno => hp ?_
          have := (Cidr.publicPart_public (x := Bits.ofNat 32 p.dst) Firewall.nonPublic_length
            (hranges t net hnetT) (by simp) (fun n hn h => hno ⟨n, hn, h⟩)).mp ⟨part, hpart, hnet⟩
          rintro ⟨n, hn, h⟩
          exact this.2 n hn h
        exact ⟨i, hi, P, hP, hw, ⟨n, hn, hsrc.symm⟩, r, hr, hhas, ts, hts, t, htm, net, hnetT, hin,
          hexp, hproto, hport⟩
      · simp at hrg
    · simp [hw] at hrg

end

end Ownlab.Daemon
