import Ownlab.Firewall

/-!
# What the ruleset's sets hold

Each set of the ruleset in terms of the policy: what `lookup`s in it answer.
-/

namespace Ownlab.Firewall

open Nft

/-! ## Facts about the sets -/

theorem set_has {s : Set} (h : (s.interval && s.keys.length == 1) = false) (key : List Value) :
    s.has key = s.elements.any (·.has key) := by
  simp [Set.has, h]

theorem proto_eq {n : Nat} {pr : Proto} : pr.number = n ↔ n = pr.number := eq_comm

/-- The packet is of this flow. -/
def Flow.Is (f : Flow) (p : Packet) : Prop :=
  p.src = f.src ∧ p.dst = f.dst ∧ p.l4 = f.proto.number ∧ p.dport = f.port

def Service.Is (s : Service) (p : Packet) : Prop :=
  p.src = s.src ∧ p.l4 = s.proto.number ∧ p.dport = s.port

theorem flow_key_has {f : Flow} {p : Packet} {t : Option Nat} :
    Element.has { key := f.key, timeout := t }
      [.num p.src, .num p.dst, .num p.l4, .num p.dport] = true ↔ f.Is p := by
  simp only [Element.has, Flow.key, Flow.Is, beq_iff_eq, List.cons.injEq, Value.num.injEq,
    and_true]
  grind

theorem service_key_has {s : Service} {p : Packet} :
    Element.has { key := s.key } [.num p.src, .num p.l4, .num p.dport] = true ↔ s.Is p := by
  simp only [Element.has, Service.key, Service.Is, beq_iff_eq, List.cons.injEq, Value.num.injEq,
    and_true]
  grind

/-- An address as its bits. -/
def Packet.dstBits (p : Packet) (w : Nat) : Bits := Bits.ofNat w p.dst

/-- The packet is one an egress rule for a range is about. -/
def Range.Is (w : Nat) (r : Range) (p : Packet) : Prop :=
  p.src = r.src ∧ r.net <+: Packet.dstBits p w ∧ p.l4 = r.proto.number ∧ p.dport = r.port

theorem range_has {w : Nat} {r : Range} {p : Packet} (hr : r.net.length ≤ w)
    (hd : p.dst < 2 ^ w) :
    (r.element w).has [.num p.src, .num p.dst, .num p.l4, .num p.dport] = true ↔ r.Is w p := by
  have h := Cidr.prefix_iff_interval (w := w) (p := r.net) (x := Packet.dstBits p w)
    (by simp [Packet.dstBits]) hr
  simp only [Packet.dstBits, Bits.val_ofNat_of_lt hd] at h
  simp only [Range.element, Element.has, Flow.key, within, Range.Is, Packet.dstBits, h,
    Bool.and_eq_true, decide_eq_true_eq, and_true]
  omega

/-! ## Leaving out ranges within others -/

theorem mem_outermost {ranges : List Range} {r : Range} :
    r ∈ outermost ranges ↔ r ∈ ranges ∧ ∀ o ∈ ranges, r.within o = false := by
  simp [outermost]

/-- Every range is inside an outermost one. -/
theorem exists_outermost {ranges : List Range} (r : Range) (hr : r ∈ ranges) :
    ∃ o ∈ outermost ranges, o.SameFlows r ∧ o.net <+: r.net := by
  by_cases h : ∀ o ∈ ranges, r.within o = false
  · exact ⟨r, mem_outermost.mpr ⟨hr, h⟩, ⟨rfl, rfl, rfl⟩, List.prefix_refl _⟩
  · simp only [Classical.not_forall, Bool.not_eq_false] at h
    obtain ⟨o, ho, hw⟩ := h
    simp only [Range.within, Bool.and_eq_true, decide_eq_true_eq, Cidr.contains_iff,
      bne_iff_ne, ne_eq] at hw
    obtain ⟨⟨hs, hp⟩, hne⟩ := hw
    have hlt : o.net.length < r.net.length := by
      have := hp.length_le
      have : o.net.length ≠ r.net.length := fun h => hne (hp.eq_of_length h)
      omega
    obtain ⟨o', ho', hs', hp'⟩ := exists_outermost o ho
    exact ⟨o', ho', ⟨hs'.1.trans hs.1, hs'.2.1.trans hs.2.1, hs'.2.2.trans hs.2.2⟩,
      hp'.trans hp⟩
termination_by r.net.length

/-- **They allow the same packets.** -/
theorem outermost_same {w : Nat} {ranges : List Range} {p : Packet} :
    (∃ r ∈ outermost ranges, r.Is w p) ↔ ∃ r ∈ ranges, r.Is w p := by
  constructor
  · rintro ⟨r, hr, h⟩
    exact ⟨r, (mem_outermost.mp hr).1, h⟩
  · rintro ⟨r, hr, h1, h2, h3, h4⟩
    obtain ⟨o, ho, ⟨hs1, hs2, hs3⟩, hp⟩ := exists_outermost r hr
    exact ⟨o, ho, h1.trans hs1.symm, hp.trans h2, by rw [hs2]; exact h3, h4.trans hs3.symm⟩

/-- Whether an address is in one of the ranges. -/
def InRanges (w : Nat) (nets : List Cidr) (a : Nat) : Prop := ∃ n ∈ nets, n <+: Bits.ofNat w a

theorem boundary_set_has {id w a : Nat} {key : KeyType} {nets : List Cidr}
    (hn : ∀ n ∈ nets, n.length ≤ w) (ha : a < 2 ^ w) :
    ({ anonymous id [key] (boundaryElements w nets) with interval := true } : Set).has [.num a]
      = true ↔ InRanges w nets a := by
  have hroundtrip : ∀ l : List Ranges.Boundary,
      ((l.map fun x => ({ key := [.num x.1], intervalEnd := x.2 } : Element)).filterMap
        (·.boundary?)) = l := by
    intro l
    induction l with
    | nil => rfl
    | cons b l ih => simpa [Element.boundary?] using ih
  have hlast : a ≤ 2 ^ w - 1 := by omega
  simp only [Set.has, anonymous, List.length_singleton, beq_self_eq_true, Bool.and_self,
    ↓reduceIte, boundaryElements, hroundtrip]
  rw [Ranges.lookup_elements ?_ hlast]
  · simp only [Ranges.In, List.mem_map, InRanges]
    constructor
    · rintro ⟨_, ⟨n, hn', rfl⟩, h⟩
      refine ⟨n, hn', (Cidr.prefix_iff_interval (by simp) (hn n hn')).mpr ?_⟩
      rwa [Bits.val_ofNat_of_lt ha]
    · rintro ⟨n, hn', h⟩
      refine ⟨_, ⟨n, hn', rfl⟩, ?_⟩
      have := (Cidr.prefix_iff_interval (by simp) (hn n hn')).mp h
      rwa [Bits.val_ofNat_of_lt ha] at this
  · simp only [List.mem_map]
    rintro _ ⟨n, hn', rfl⟩
    have := Cidr.hi_lt (hn n hn')
    exact ⟨Cidr.lo_le_hi w n, by simp only; omega⟩

theorem nonPublic_length : ∀ n ∈ nonPublic, n.length ≤ 32 := by
  intro n hn
  obtain ⟨_, _, rfl⟩ := List.mem_map.mp hn
  exact Cidr.length_ofNat_le ..

theorem nonPublic6_length : ∀ n ∈ nonPublic6, n.length ≤ 128 := by
  intro n hn
  obtain ⟨_, _, rfl⟩ := List.mem_map.mp hn
  exact Cidr.length_ofNat_le ..

theorem ndpSources_length : ∀ n ∈ ndpSources, n.length ≤ 128 := by
  simp only [ndpSources, List.mem_cons, List.not_mem_nil, or_false]
  rintro n (rfl | rfl) <;> exact Cidr.length_ofNat_le ..

/-! ## Who may do what, without the rules -/

/-- An address that is nobody's in particular: none (`::`), or a link-local one. -/
def LinkLocal (a : Nat) : Prop := InRanges 128 ndpSources a

/-- An address of the public internet (`is_public`). -/
def Public (f : Family) (a : Nat) : Prop :=
  match f with
  | .v4 => ¬ InRanges 32 nonPublic a
  | .v6 => ¬ InRanges 128 nonPublic6 a

/-- From an instance to an instance. -/
def EastWest (P : Policy) (p : Packet) : Prop :=
  isTap p.iif ∧ isTap p.oif ∧ p.family = .v6 ∧
    ((∃ f ∈ P.allow, f.Is p) ∨ (p.src, p.dst) ∈ P.allowAny)

/-- From the tailnet to an instance that is open to it, or from an instance to
the tailnet: only what the daemon said yes to. -/
def Tailnet (P : Policy) (D : Runtime) (p : Packet) : Prop :=
  p.family = .v6 ∧ p.mark ≠ refusedMark ∧ (∃ f ∈ D.connected, f.Is p) ∧
    ((p.iif = tailnetIf ∧ isTap p.oif ∧ p.dst ∈ P.tailnet) ∨
      (isTap p.iif ∧ p.oif = tailnetIf))

/-- An unexpired DNS answer for the packet's destination, to a name one of the
instance's hostname rules is for. -/
def Learned (P : Policy) (D : Runtime) (f : Family) (p : Packet) : Prop :=
  ∃ a ∈ D.answers, a.left ≠ 0 ∧ a.family = f ∧ ∃ flow ∈ P.answerFlows f a, flow.Is p

/-- The instance has a hostname rule for the port. -/
def HasHostRule (P : Policy) (f : Family) (p : Packet) : Prop :=
  ∃ h ∈ P.hosts, p.l4 = h.proto.number ∧ p.dport = h.port ∧
    match f with
    | .v4 => p.src = h.src
    | .v6 => P.ipv6Of h.src = some p.src

def Policy.ranges (P : Policy) : Family → List Range
  | .v4 => P.egress
  | .v6 => P.egress6

def Policy.any (P : Policy) : Family → List Service
  | .v4 => P.egressAny
  | .v6 => P.egressAny6

def Family.width : Family → Nat
  | .v4 => 32
  | .v6 => 128

/-- From an instance to the internet. -/
def Egress (P : Policy) (D : Runtime) (p : Packet) : Prop :=
  isTap p.iif ∧ p.oif = uplinkIf ∧
    ((∃ r ∈ P.ranges p.family, r.Is (Family.width p.family) p) ∨
      Learned P D p.family p ∨
      (Public p.family p.dst ∧ ∃ s ∈ P.any p.family, s.Is p) ∨
      (p.ct = .established ∧ HasHostRule P p.family p))

/-- The addresses and ranges are of the widths they should be. The types say so
in Rust. -/
structure WellFormed (P : Policy) (p : Packet) : Prop where
  src : p.src < 2 ^ Family.width p.family
  dst : p.dst < 2 ^ Family.width p.family
  egress : ∀ r ∈ P.egress, r.net.length ≤ 32
  egress6 : ∀ r ∈ P.egress6, r.net.length ≤ 128

/-! ## Each set, in those terms -/

section sets
variable {P : Policy} {D : Runtime} {p : Packet}

theorem allow6_has : P.allow6Set.has [.num p.src, .num p.dst, .num p.l4, .num p.dport] = true ↔
    ∃ f ∈ P.allow, f.Is p := by
  rw [set_has rfl]
  simp only [Policy.allow6Set, List.any_map, List.any_eq_true, Function.comp, flow_key_has]

theorem allowAny6_has : P.allowAny6Set.has [.num p.src, .num p.dst] = true ↔
    (p.src, p.dst) ∈ P.allowAny := by
  rw [set_has rfl]
  simp only [Policy.allowAny6Set, List.any_map, List.any_eq_true, Function.comp, Element.has,
    beq_iff_eq, List.cons.injEq, Value.num.injEq, and_true]
  constructor
  · rintro ⟨⟨a, b⟩, h, rfl, rfl⟩; exact h
  · exact fun h => ⟨_, h, rfl, rfl⟩

theorem tailnet6_has : P.tailnet6Set.has [.num p.dst] = true ↔ p.dst ∈ P.tailnet := by
  rw [set_has rfl]
  simp [Policy.tailnet6Set, Element.has]

theorem connected6_has {c : List Flow} :
    (connected6Set c).has [.num p.src, .num p.dst, .num p.l4, .num p.dport] = true ↔
      ∃ f ∈ c, f.Is p := by
  rw [set_has rfl]
  simp only [connected6Set, List.any_map, List.any_eq_true, Function.comp, flow_key_has]

theorem egress4_has (h : WellFormed P p) (hf : p.family = .v4) :
    P.egress4Set.has [.num p.src, .num p.dst, .num p.l4, .num p.dport] = true ↔
      ∃ r ∈ P.egress, r.Is 32 p := by
  have hd : p.dst < 2 ^ 32 := by have := h.dst; rwa [hf] at this
  rw [set_has rfl]
  simp only [Policy.egress4Set, List.any_map, List.any_eq_true, Function.comp]
  rw [← outermost_same]
  exact exists_congr fun r => and_congr_right fun hr =>
    range_has (h.egress r (mem_outermost.mp hr).1) hd

theorem egress6_has (h : WellFormed P p) (hf : p.family = .v6) :
    P.egress6Set.has [.num p.src, .num p.dst, .num p.l4, .num p.dport] = true ↔
      ∃ r ∈ P.egress6, r.Is 128 p := by
  have hd : p.dst < 2 ^ 128 := by have := h.dst; rwa [hf] at this
  rw [set_has rfl]
  simp only [Policy.egress6Set, List.any_map, List.any_eq_true, Function.comp]
  rw [← outermost_same]
  exact exists_congr fun r => and_congr_right fun hr =>
    range_has (h.egress6 r (mem_outermost.mp hr).1) hd

theorem mem_learned {f : Family} {as : List Answer} {flow : Flow} :
    (∃ ms, (flow, ms) ∈ P.learned f as) ↔ ∃ a ∈ as, flow ∈ P.answerFlows f a := by
  simp only [Policy.learned, List.mem_map, Prod.mk.injEq]
  constructor
  · rintro ⟨_, f, hf, rfl, _⟩
    simpa [List.mem_mergeSort, List.mem_eraseDups] using hf
  · intro h
    exact ⟨_, flow, by simpa [List.mem_mergeSort, List.mem_eraseDups] using h, rfl, rfl⟩

theorem learned_iff {f : Family} :
    (∃ flow, (∃ ms, (flow, ms) ∈ P.learned f D.answers) ∧ flow.Is p) ↔ Learned P D f p := by
  simp only [mem_learned, Learned]
  constructor
  · rintro ⟨flow, ⟨a, ha, hf⟩, h⟩
    refine ⟨a, ha, ?_, ?_, flow, hf, h⟩ <;>
    · unfold Policy.answerFlows at hf
      split at hf
      · simp at hf
      · simp_all
  · rintro ⟨a, ha, _, _, flow, hf, h⟩
    exact ⟨flow, ⟨a, ha, hf⟩, h⟩

theorem learned4_has :
    (P.learned4Set D.answers).has [.num p.src, .num p.dst, .num p.l4, .num p.dport] = true ↔
      Learned P D .v4 p := by
  rw [set_has rfl, ← learned_iff]
  simp only [Policy.learned4Set, List.any_map, List.any_eq_true, Function.comp, flow_key_has,
    Prod.exists]
  grind

theorem learned6_has :
    (P.learned6Set D.answers).has [.num p.src, .num p.dst, .num p.l4, .num p.dport] = true ↔
      Learned P D .v6 p := by
  rw [set_has rfl, ← learned_iff]
  simp only [Policy.learned6Set, List.any_map, List.any_eq_true, Function.comp, flow_key_has,
    Prod.exists]
  grind

theorem egressAny4_has : P.egressAny4Set.has [.num p.src, .num p.l4, .num p.dport] = true ↔
    ∃ s ∈ P.egressAny, s.Is p := by
  rw [set_has rfl]
  simp only [Policy.egressAny4Set, List.any_map, List.any_eq_true, Function.comp,
    service_key_has]

theorem egressAny6_has : P.egressAny6Set.has [.num p.src, .num p.l4, .num p.dport] = true ↔
    ∃ s ∈ P.egressAny6, s.Is p := by
  rw [set_has rfl]
  simp only [Policy.egressAny6Set, List.any_map, List.any_eq_true, Function.comp,
    service_key_has]

theorem mem_hostServices {s : Service} :
    s ∈ P.hostServices ↔ ∃ h ∈ P.hosts, s = ⟨h.src, h.proto, h.port⟩ := by
  simp only [Policy.hostServices, List.mem_mergeSort, List.mem_eraseDups, List.mem_map]
  exact exists_congr fun _ => and_congr_right fun _ => eq_comm

theorem hosts4_has : P.hosts4Set.has [.num p.src, .num p.l4, .num p.dport] = true ↔
    HasHostRule P .v4 p := by
  rw [set_has rfl]
  simp only [Policy.hosts4Set, List.any_map, List.any_eq_true, Function.comp, service_key_has,
    mem_hostServices, HasHostRule, Service.Is]
  grind

theorem hosts6_has : P.hosts6Set.has [.num p.src, .num p.l4, .num p.dport] = true ↔
    HasHostRule P .v6 p := by
  rw [set_has rfl]
  simp only [Policy.hosts6Set, List.any_eq_true, List.mem_filterMap, Option.map_eq_some_iff,
    HasHostRule]
  constructor
  · rintro ⟨_, ⟨s, hs, src, hsrc, rfl⟩, h⟩
    obtain ⟨r, hr, rfl⟩ := mem_hostServices.mp hs
    obtain ⟨h1, h2, h3⟩ := service_key_has.mp h
    exact ⟨r, hr, h2, h3, by simp only at h1 hsrc ⊢; rw [hsrc, h1]⟩
  · rintro ⟨r, hr, h1, h2, h3⟩
    exact ⟨_, ⟨_, mem_hostServices.mpr ⟨r, hr, rfl⟩, p.src, h3, rfl⟩,
      service_key_has.mpr ⟨rfl, h1, h2⟩⟩

theorem nonPublic4_has (h : WellFormed P p) (hf : p.family = .v4) :
    nonPublic4Set.has [.num p.dst] = true ↔ ¬ Public .v4 p.dst := by
  have hd : p.dst < 2 ^ 32 := by have := h.dst; rwa [hf] at this
  simp only [Public, Classical.not_not]
  exact boundary_set_has nonPublic_length hd

theorem nonPublic6_has (h : WellFormed P p) (hf : p.family = .v6) :
    nonPublic6Set.has [.num p.dst] = true ↔ ¬ Public .v6 p.dst := by
  have hd : p.dst < 2 ^ 128 := by have := h.dst; rwa [hf] at this
  simp only [Public, Classical.not_not]
  exact boundary_set_has nonPublic6_length hd

theorem ndpSources_has {a : Nat} (h : a < 2 ^ 128) :
    ndpSourcesSet.has [.num a] = true ↔ LinkLocal a :=
  boundary_set_has ndpSources_length h

theorem endpoints_has {n : List Char} {a : Nat} :
    P.endpointsSet.has [.name n, .num a] = true ↔ ∃ e ∈ P.endpoints, e.tap = n ∧ e.ip = a := by
  rw [set_has rfl]
  simp only [Policy.endpointsSet, List.any_map, List.any_eq_true, Function.comp, Element.has,
    beq_iff_eq, List.cons.injEq, Value.num.injEq, Value.name.injEq, and_true]

theorem endpoints6_has {n : List Char} {a : Nat} :
    P.endpoints6Set.has [.name n, .num a] = true ↔
      ∃ e ∈ P.endpoints, e.tap = n ∧ e.ip6 = some a := by
  rw [set_has rfl]
  simp only [Policy.endpoints6Set, List.any_eq_true, List.mem_filterMap, Option.map_eq_some_iff]
  constructor
  · rintro ⟨_, ⟨e, he, a', ha', rfl⟩, h⟩
    simp only [Element.has, beq_iff_eq, List.cons.injEq, Value.num.injEq, Value.name.injEq,
      and_true] at h
    exact ⟨e, he, h.1, h.2 ▸ ha'⟩
  · rintro ⟨e, he, rfl, h⟩
    exact ⟨_, ⟨e, he, a, h, rfl⟩, by simp [Element.has]⟩

theorem s3Clients_has : P.s3ClientsSet.has [.num p.src] = true ↔ p.src ∈ P.s3Clients := by
  rw [set_has rfl]
  simp [Policy.s3ClientsSet, Element.has]

theorem numbers_has {id n : Nat} {k : KeyType} {ns : List Nat} :
    (numbers id k ns).has [.num n] = true ↔ n ∈ ns := by
  rw [set_has rfl]
  simp [numbers, anonymous, Element.has]

end sets

end Ownlab.Firewall
