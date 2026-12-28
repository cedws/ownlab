import Ownlab.Daemon
import Ownlab.Ipam

/-!
# Instances' addresses (`Daemon::new_instance`)

Why no two live instances have an address in common, whatever happens to
projects and their subnets in the meantime: a subnet may be handed out again
while instances that had it are still stopping.
-/

namespace Ownlab.Daemon

/-- A network, as a project has it now: `NetworkRecord`. -/
structure Network where
  base : Nat
  len : Nat
  net6 : Option Nat
  deriving DecidableEq, Repr

/-- Its subnets are ones: in IPv4's range, and a /64. -/
def Network.Valid (n : Network) : Prop :=
  n.base + Ipam.size n.len ≤ 2 ^ 32 ∧ ∀ a, n.net6 = some a → ∃ k, a = 2 ^ 64 * k

/-- The live instances' addresses. -/
def addresses (live : List Instance) : List (Nat × Option Nat) :=
  live.flatMap fun i => i.nets.map fun a => (a.ip, a.ip6)

/-- The address of a new instance: the one its slot had before, or a free one.
`others` are those that other slots keep. -/
def pick (live : List Instance) (n : Network) (lease : Option Nat) (others : List Nat) :
    Option Nat :=
  let used := Ipam.used n.base n.net6 (addresses live) ++ others
  let free := Ipam.allocate n.base n.len used
  match lease with
  | some ip =>
    if n.base ≤ ip ∧ ip < n.base + Ipam.size n.len ∧ ip ≠ Ipam.gateway n.base n.len ∧ ip ∉ used
    then some ip else free
  | none => free

/-- An interface that `new_instance` makes. -/
def Attaches (live : List Instance) (a : Attachment) : Prop :=
  ∃ n : Network, n.Valid ∧ ∃ lease others, pick live n lease others = some a.ip ∧
    a.ip6 = n.net6.map fun s6 => Ipam.address6 s6 n.base a.ip

/-- The live instances there may be. -/
inductive Reachable : List Instance → Prop
  | none : Reachable []
  | new {live : List Instance} {i : Instance} :
    Reachable live → (∀ a ∈ i.nets, Attaches live a) → Reachable (i :: live)
  /-- Some finish. -/
  | finish {live rest : List Instance} : Reachable live → rest ⊆ live → Reachable rest
  /-- Their workload is deleted, or anything else but their interfaces changes. -/
  | change {live : List Instance} {f : Instance → Instance} :
    Reachable live → (∀ i, (f i).nets = i.nets) → Reachable (live.map f)

theorem attaches_free {live : List Instance} {a : Attachment} (h : Attaches live a) :
    ∀ j ∈ live, ∀ b ∈ j.nets, b.ip ≠ a.ip ∧ ∀ x, a.ip6 = some x → b.ip6 ≠ some x := by
  obtain ⟨n, ⟨hsize, h6⟩, lease, others, hpick, hip6⟩ := h
  have key : n.base ≤ a.ip ∧ a.ip < n.base + Ipam.size n.len ∧
      a.ip ∉ Ipam.used n.base n.net6 (addresses live) ++ others := by
    have free : ∀ {x}, Ipam.allocate n.base n.len
        (Ipam.used n.base n.net6 (addresses live) ++ others) = some x →
        n.base ≤ x ∧ x < n.base + Ipam.size n.len ∧
          x ∉ Ipam.used n.base n.net6 (addresses live) ++ others := fun h =>
      have ⟨hu, hn⟩ := Ipam.allocate_sound h
      ⟨(Ipam.hosts_inside hu.1).1, (Ipam.hosts_inside hu.1).2, hn⟩
    unfold pick at hpick
    simp only at hpick
    split at hpick
    · split at hpick
      · rename_i hc
        cases hpick
        exact ⟨hc.1, hc.2.1, hc.2.2.2⟩
      · exact free hpick
    · exact free hpick
  obtain ⟨hlo, hhi, hfree⟩ := key
  simp only [List.mem_append, not_or] at hfree
  obtain ⟨k, hk⟩ : ∃ k, ∀ s, n.net6 = some s → s = 2 ^ 64 * k := by
    cases hs : n.net6 with
    | none => exact ⟨0, by simp⟩
    | some s =>
      obtain ⟨k, hk⟩ := h6 s hs
      exact ⟨k, by rintro _ ⟨⟩; exact hk⟩
  intro j hj b hb
  have hmem : (b.ip, b.ip6) ∈ addresses live :=
    List.mem_flatMap.mpr ⟨j, hj, List.mem_map.mpr ⟨b, hb, rfl⟩⟩
  obtain ⟨h1, h2⟩ := Ipam.used_free hk hlo (by omega) hfree.1 _ hmem
  refine ⟨h1, fun x hx => ?_⟩
  rw [hip6] at hx
  obtain ⟨s, hs, rfl⟩ := Option.map_eq_some_iff.mp hx
  exact h2 s hs

/-- **No two live instances have an address in common**, IPv4 or IPv6. -/
theorem addresses_unique {live : List Instance} (h : Reachable live) :
    ∀ i ∈ live, ∀ j ∈ live, ∀ a ∈ i.nets, ∀ b ∈ j.nets,
      (a.ip = b.ip ∨ ∃ x, a.ip6 = some x ∧ b.ip6 = some x) → i = j := by
  induction h with
  | none => simp
  | new _ hnew ih =>
    intro i hi j hj a ha b hb hab
    rcases List.mem_cons.mp hi with rfl | hi' <;> rcases List.mem_cons.mp hj with rfl | hj'
    · rfl
    · obtain ⟨h1, h2⟩ := attaches_free (hnew a ha) j hj' b hb
      rcases hab with h | ⟨x, hx, hx'⟩
      · exact absurd h.symm h1
      · exact absurd hx' (h2 x hx)
    · obtain ⟨h1, h2⟩ := attaches_free (hnew b hb) i hi' a ha
      rcases hab with h | ⟨x, hx, hx'⟩
      · exact absurd h h1
      · exact absurd hx (h2 x hx')
    · exact ih i hi' j hj' a ha b hb hab
  | finish _ hsub ih => exact fun i hi j hj => ih i (hsub hi) j (hsub hj)
  | change _ hf ih =>
    intro i hi j hj a ha b hb hab
    obtain ⟨i, hi', rfl⟩ := List.mem_map.mp hi
    obtain ⟨j, hj', rfl⟩ := List.mem_map.mp hj
    rw [hf] at ha hb
    rw [ih i hi' j hj' a ha b hb hab]

theorem Reachable.unique {W : World} (h : Reachable W.live) : W.Unique := by
  rintro i hi j hj x ⟨a, ha, hax⟩ ⟨b, hb, hbx⟩
  exact addresses_unique h i hi j hj a ha b hb (.inr ⟨x, hax, hbx⟩)

end Ownlab.Daemon
