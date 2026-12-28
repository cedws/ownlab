import Ownlab.FirewallSets

/-!
# Whether the kernel takes the ruleset

`egress4` and `egress6` hold ranges with concatenated keys. When a range is added
to such a set (`nft_pipapo_insert`), the kernel looks up its first and its last
key, and refuses it if either is in the set already, unless as this very range.
One refused element fails the whole transaction.

**Finding:** nothing keeps the ranges of a policy apart, so an ordinary policy can
be refused (`nested_ranges_fail`). The old ruleset then stays, for all projects,
until the policy changes. `outermost` is a repair, proved to always load and to
mean the same.
-/

namespace Ownlab.Firewall

/-- The ranges are for the same source, protocol, and port. -/
def Range.SameFlows (a b : Range) : Prop :=
  a.src = b.src ∧ a.proto = b.proto ∧ a.port = b.port

instance (a b : Range) : Decidable (a.SameFlows b) := inferInstanceAs (Decidable (_ ∧ _ ∧ _))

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

/-- `o` is a wider range for the same flows. -/
def Range.within (r o : Range) : Bool :=
  decide (o.SameFlows r) && Cidr.contains o.net r.net && o.net != r.net

/-- The ranges that aren't inside another one, each once. -/
def outermost (ranges : List Range) : List Range :=
  (ranges.filter fun r => !ranges.any r.within).eraseDups

theorem nodup_eraseDups (l : List Range) : l.eraseDups.Nodup := by
  match l with
  | [] => simp
  | a :: l =>
    rw [List.eraseDups_cons, List.nodup_cons]
    exact ⟨by simp [List.mem_eraseDups], nodup_eraseDups _⟩
termination_by l.length
decreasing_by simpa using Nat.lt_succ_of_le (List.length_filter_le ..)

theorem mem_outermost {ranges : List Range} {r : Range} :
    r ∈ outermost ranges ↔ r ∈ ranges ∧ ∀ o ∈ ranges, r.within o = false := by
  simp [outermost]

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
theorem outermost_same {w : Nat} {ranges : List Range} {p : Nft.Packet} :
    (∃ r ∈ outermost ranges, r.Is w p) ↔ ∃ r ∈ ranges, r.Is w p := by
  constructor
  · rintro ⟨r, hr, h⟩
    exact ⟨r, (mem_outermost.mp hr).1, h⟩
  · rintro ⟨r, hr, h1, h2, h3, h4⟩
    obtain ⟨o, ho, ⟨hs1, hs2, hs3⟩, hp⟩ := exists_outermost r hr
    exact ⟨o, ho, h1.trans hs1.symm, hp.trans h2, by rw [hs2]; exact h3, h4.trans hs3.symm⟩

end Ownlab.Firewall
