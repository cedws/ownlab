import Ownlab.Published

/-!
# Listening on published ports

`Listeners::sync` in `ownlab-daemon/src/supervisor.rs`: the supervisor is told which
sockets of the host are published, each time that changes and again while some couldn't be
bound. `Published` says which those are, and where connections to them go.
-/

namespace Ownlab.Listeners

open Published (Ip overlap overlap_comm)

abbrev Socket := Ip × Nat

/-- Whether the kernel refuses to have something listen on both. -/
def clash (a b : Socket) : Bool := a.2 == b.2 && overlap a.1 b.1

/-- Bind what isn't bound yet, one after the other. `taken` is what others listen on. Gives
what is bound then, and what couldn't be. -/
def bind (taken : List Socket) : List Socket → List Socket → List Socket × List Socket
  | [], bound => (bound, [])
  | s :: wanted, bound =>
    if s ∈ bound then bind taken wanted bound
    else if (taken ++ bound).any (clash s) then
      let r := bind taken wanted bound
      (r.1, s :: r.2)
    else bind taken wanted (s :: bound)

/-- `sync`: what isn't wanted any more is closed before anything is bound. -/
def sync (taken wanted bound : List Socket) : List Socket × List Socket :=
  bind taken wanted (bound.filter (· ∈ wanted))

/-- No two clash, as `Published.no_clash` has it for what is published. -/
def Apart (l : List Socket) : Prop := ∀ a ∈ l, ∀ b ∈ l, a ≠ b → clash a b = false

theorem bind_spec {taken all : List Socket} (ha : Apart all) :
    ∀ (wanted bound : List Socket), (∀ s ∈ wanted, s ∈ all) → (∀ s ∈ bound, s ∈ all) → ∀ s,
      (s ∈ (bind taken wanted bound).1 ↔
        s ∈ bound ∨ s ∈ wanted ∧ taken.any (clash s) = false) ∧
      (s ∈ (bind taken wanted bound).2 ↔
        s ∈ wanted ∧ s ∉ bound ∧ taken.any (clash s) = true) := by
  intro wanted
  induction wanted with
  | nil => intro bound _ _ s; simp [bind]
  | cons w wanted ih =>
    intro bound hw hb s
    have hw' : ∀ s ∈ wanted, s ∈ all := fun s h => hw s (List.mem_cons_of_mem _ h)
    have hwa := hw w List.mem_cons_self
    unfold bind
    by_cases h1 : w ∈ bound
    · rw [ite_eq_left h1]
      have := ih bound hw' hb s
      refine ⟨this.1.trans ?_, this.2.trans ?_⟩ <;> by_cases hs : s = w <;> simp [hs, h1]
    · rw [ite_eq_right h1]
      have hfree : bound.any (clash w) = false := by
        rw [List.any_eq_false]
        intro b hm
        rw [ha w hwa b (hb b hm) (fun h => h1 (h ▸ hm))]
        simp
      rw [List.any_append, hfree, Bool.or_false]
      by_cases h2 : taken.any (clash w) = true
      · rw [ite_eq_left h2]
        have := ih bound hw' hb s
        refine ⟨this.1.trans ?_, ?_⟩
        · by_cases hs : s = w <;> simp [hs, h1, h2]
        · simp only [List.mem_cons, this.2]
          by_cases hs : s = w <;> simp [hs, h1, h2]
      · rw [ite_eq_right h2]
        have h2 : taken.any (clash w) = false := by simpa using h2
        have := ih (w :: bound) hw' (fun s h => by
          rcases List.mem_cons.1 h with rfl | h
          · exact hwa
          · exact hb s h) s
        refine ⟨this.1.trans ?_, this.2.trans ?_⟩ <;> by_cases hs : s = w <;> simp [hs, h1, h2]

/-- **A published port is listened on unless another program has it**, whatever was published
before: also if only its address has changed, which clashes with the one it had. -/
theorem bound_iff {taken wanted bound : List Socket} (ha : Apart wanted) {s : Socket} :
    s ∈ (sync taken wanted bound).1 ↔
      s ∈ wanted ∧ (s ∈ bound ∨ taken.any (clash s) = false) := by
  have := (bind_spec (taken := taken) ha wanted (bound.filter (· ∈ wanted)) (fun _ h => h)
    (fun s h => by simpa using (List.mem_filter.1 h).2) s).1
  rw [sync, this, List.mem_filter, decide_eq_true_eq]
  by_cases h : s ∈ wanted <;> simp [h]

/-- **Each that isn't is said to be missing**, and no other. -/
theorem failed_iff {taken wanted bound : List Socket} (ha : Apart wanted) {s : Socket} :
    s ∈ (sync taken wanted bound).2 ↔ s ∈ wanted ∧ s ∉ (sync taken wanted bound).1 := by
  have := (bind_spec (taken := taken) ha wanted (bound.filter (· ∈ wanted)) (fun _ h => h)
    (fun s h => by simpa using (List.mem_filter.1 h).2) s).2
  rw [bound_iff ha, sync, this, List.mem_filter, decide_eq_true_eq]
  by_cases h : s ∈ wanted <;> by_cases h' : s ∈ bound <;> simp [h, h']

/-- **Once the other program is gone, the next time gets them all.** -/
theorem freed {wanted bound : List Socket} (ha : Apart wanted) :
    (∀ s, s ∈ (sync [] wanted bound).1 ↔ s ∈ wanted) ∧ (sync [] wanted bound).2 = [] := by
  have h : ∀ s, s ∈ (sync [] wanted bound).1 ↔ s ∈ wanted := fun s => by simp [bound_iff ha]
  refine ⟨h, List.eq_nil_iff_forall_not_mem.2 fun s hs => ?_⟩
  obtain ⟨h1, h2⟩ := (failed_iff ha).1 hs
  exact h2 ((h s).2 h1)

end Ownlab.Listeners
