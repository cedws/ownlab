import Ownlab.FirewallSets

/-!
# Whether the kernel takes the ruleset

`egress4` and `egress6` hold ranges with concatenated keys. When a range is added
to such a set (`nft_pipapo_insert`), the kernel looks up its first and its last
key, and refuses it if either is in the set already, unless as this very range.
One refused element fails the whole transaction.

A policy's ranges are what people write, and one within another is nothing odd.
The Rust code leaves those out (`outermost`); then the kernel takes the rest
(`ruleset_loads`), which allow the same (`outermost_same`). It used not to, and
the old ruleset stayed, for all projects, until the policy changed
(`nested_ranges_fail`).
-/

namespace Ownlab.Firewall

/-- With `old` in the set, the kernel refuses `new`. -/
def Range.Refuses (w : Nat) (old new : Range) : Prop :=
  old ≠ new ∧ old.SameFlows new ∧
    (old.net <+: new.net ++ List.replicate (w - new.net.length) false ∨
      old.net <+: new.net ++ List.replicate (w - new.net.length) true)

/-- The kernel takes all of the ranges, added in this order. -/
def Loads (w : Nat) (ranges : List Range) : Prop :=
  ranges.Pairwise fun old new => ¬ old.Refuses w new

/-- **A range followed by one inside it fails**, on the same port. -/
theorem nested_ranges_fail {w : Nat} {ranges : List Range} {outer inner : Range}
    (h : List.Sublist [outer, inner] ranges) (hs : outer.SameFlows inner)
    (hin : outer.net <+: inner.net) (hne : outer ≠ inner) : ¬ Loads w ranges := by
  intro hl
  have := List.pairwise_cons.mp (hl.sublist h)
  exact this.1 inner (by simp) ⟨hne, hs, .inl (hin.trans (List.prefix_append ..))⟩

/-- For example `worker -> internet: 1.0.0.0/8:443, 1.2.0.0/16:443`. (Checked
against a kernel, which answers `EEXIST`.) -/
example : ¬ Loads 32
    [⟨ip4 10 80 0 2, Cidr.ofNat 32 (ip4 1 0 0 0) 8, .tcp, 443⟩,
     ⟨ip4 10 80 0 2, Cidr.ofNat 32 (ip4 1 2 0 0) 16, .tcp, 443⟩] :=
  nested_ranges_fail (List.Sublist.refl _) ⟨rfl, rfl, rfl⟩ (by decide) (by decide)

/-- Ranges that aren't nested always load. -/
theorem loads_of_disjoint {w : Nat} {ranges : List Range}
    (h : ranges.Pairwise fun a b => a.SameFlows b → ¬ a.net <+: b.net ∧ ¬ b.net <+: a.net) :
    Loads w ranges := by
  refine h.imp fun {a b} h ⟨_, hs, hov⟩ => ?_
  have := h hs
  rcases hov with hov | hov <;>
    exact (Cidr.nested hov (List.prefix_append ..)).elim this.1 this.2

theorem nodup_eraseDups (l : List Range) : l.eraseDups.Nodup := by
  match l with
  | [] => simp
  | a :: l =>
    rw [List.eraseDups_cons, List.nodup_cons]
    exact ⟨by simp [List.mem_eraseDups], nodup_eraseDups _⟩
termination_by l.length
decreasing_by simpa using Nat.lt_succ_of_le (List.length_filter_le ..)

/-- **The outermost ranges always load.** -/
theorem outermost_loads (w : Nat) (ranges : List Range) : Loads w (outermost ranges) := by
  apply loads_of_disjoint
  have hnd : (outermost ranges).Nodup := nodup_eraseDups _
  refine hnd.imp_of_mem fun {a b} ha hb hne hs => ?_
  obtain ⟨ha, ha'⟩ := mem_outermost.mp ha
  obtain ⟨hb, hb'⟩ := mem_outermost.mp hb
  have hnet : a.net ≠ b.net := fun h => hne <| by
    obtain ⟨_, _, _, _⟩ := a; obtain ⟨_, _, _, _⟩ := b
    obtain ⟨h1, h2, h3⟩ := hs
    simp_all
  constructor
  · intro h
    have := hb' a ha
    simp [Range.within, hs, h, hnet] at this
  · intro h
    have := ha' b hb
    have hs' : b.SameFlows a := ⟨hs.1.symm, hs.2.1.symm, hs.2.2.symm⟩
    simp [Range.within, hs', h, Ne.symm hnet] at this

/-- **The ruleset's ranges load, whatever the policy.** -/
theorem ruleset_loads (P : Policy) :
    Loads 32 (outermost P.egress) ∧ Loads 128 (outermost P.egress6) :=
  ⟨outermost_loads .., outermost_loads ..⟩

end Ownlab.Firewall
