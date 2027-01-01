import Ownlab.Trash

/-!
# What the last daemon left

`recover` in `ownlab-daemon/src/recovery.rs`. A daemon can stop at any moment, and the next one
finds job runs and backups that are recorded as running, data on its way to the trash, and databases
whose restore didn't finish. Everything that takes requests, or starts something, has to be given
what only `recover` returns, so Rust's compiler checks that it comes later (`Step.begin`, `.serve`).
-/

namespace Ownlab.Startup

inductive Status
  | running | succeeded | failed | skipped
  deriving DecidableEq, Repr, Inhabited

/-- `sched::recover` and `backup::recover`. -/
def settle : Status → Status
  | .running => .failed
  | s => s

/-! ## Job runs and backups -/

abbrev Id := Nat

structure State where
  /-- In the store. -/
  saved : Id → Option Status
  /-- This daemon is at it. -/
  mine : Id → Bool
  /-- It is done, but that couldn't be saved. -/
  unsaved : Id → Bool
  /-- `Recovered` is there. -/
  serving : Bool

def State.empty : State := ⟨fun _ => none, fun _ => false, fun _ => false, false⟩

def set (f : Id → α) (i : Id) (b : α) : Id → α := fun j => if j = i then b else f j

inductive Step : State → State → Prop
  /-- The daemon stops, and another starts. -/
  | crash (s : State) : Step s { s with mine := fun _ => false, serving := false }
  | settle (s : State) (i : Id) : s.serving = false →
      Step s { s with saved := set s.saved i ((s.saved i).map settle) }
  /-- Once all were looked at. -/
  | serve (s : State) : (∀ i, s.saved i ≠ some .running) →
      Step s { s with serving := true, unsaved := fun _ => false }
  /-- It is known to be running before that is saved. -/
  | begin (s : State) (i : Id) : s.serving = true → s.saved i = none →
      Step s { s with mine := set s.mine i true }
  | save (s : State) (i : Id) : s.mine i = true → s.saved i = none →
      Step s { s with saved := set s.saved i (some .running) }
  | finish (s : State) (i : Id) (r : Status) : s.mine i = true → r ≠ .running →
      Step s { s with saved := set s.saved i (some r), mine := set s.mine i false }
  | unsaved (s : State) (i : Id) : s.mine i = true →
      Step s { s with mine := set s.mine i false, unsaved := set s.unsaved i true }

inductive Reachable : State → Prop
  | start : Reachable .empty
  | step {s t : State} : Reachable s → Step s t → Reachable t

structure Good (s : State) : Prop where
  known : s.serving = true → ∀ i, s.saved i = some .running → s.mine i = true ∨ s.unsaved i = true
  none : s.serving = false → ∀ i, s.mine i = false

theorem good {s : State} (h : Reachable s) : Good s := by
  induction h with
  | start => exact ⟨by simp [State.empty], fun _ _ => rfl⟩
  | @step s t _ st g =>
    have busy : ∀ i, s.mine i = true → s.serving = true := fun i hi => by
      cases h : s.serving with
      | true => rfl
      | false => rw [g.none h i] at hi; cases hi
    cases st with
    | crash => exact ⟨by simp, fun _ _ => rfl⟩
    | settle i hs => exact ⟨by simp [hs], g.none⟩
    | serve hn => exact ⟨fun _ i hi => (hn i hi).elim, by simp⟩
    | begin i hs hi =>
      refine ⟨fun _ j hj => ?_, by simp [hs]⟩
      simp only [set]; split
      · exact .inl rfl
      · exact g.known hs j hj
    | save i hm hi =>
      refine ⟨fun hs j hj => ?_, g.none⟩
      simp only [set] at hj; split at hj
      · rename_i e; exact .inl (e ▸ hm)
      · exact g.known hs j hj
    | finish i r hm hr =>
      refine ⟨fun hs j hj => ?_, by simp [busy i hm]⟩
      simp only [set] at hj ⊢; split at hj
      · simp at hj; exact (hr hj).elim
      · rename_i e; simp only [e, ite_false]; exact g.known hs j hj
    | unsaved i hm =>
      refine ⟨fun hs j hj => ?_, by simp [busy i hm]⟩
      simp only [set]; split
      · exact .inr rfl
      · exact g.known hs j hj

/-- **What is said to be running is**, unless its end couldn't be saved; the next start corrects
that. -/
theorem running_is_running {s : State} (h : Reachable s) (hs : s.serving = true) {i : Id}
    (hi : s.saved i = some .running) : s.mine i = true ∨ s.unsaved i = true :=
  (good h).known hs i hi

/-- **Nothing that this daemon is doing is taken for what the last one left.** -/
theorem only_old_settled {s : State} (h : Reachable s) (hs : s.serving = false) (i : Id) :
    s.mine i = false := (good h).none hs i

theorem settle_settles (s : Status) : settle s ≠ .running := by cases s <;> simp [settle]

/-- What had ended stays as it was. -/
theorem settle_ended {s : Status} (h : s ≠ .running) : settle s = s := by
  cases s <;> simp_all [settle]

/-! ## Databases that were being restored -/

open Trash in
/-- **A database whose restore was cut short has the data back that it had before**, wherever the
daemon stopped, and also if it stopped again while it undid that. The data of everything else is as
it was. -/
theorem restore_undone {w : World} (h : Inv w) {ids : List Trash.Id} (hids : Entries ids w)
    {i : Trash.Id} {p : Place} (hl : w.live p = true) {d : Data}
    (hi : w.view (.trash i) = some d) :
    let w' := run (run w (recover ids w)) (rollBack i p)
    Inv w' ∧ w'.view (.live p) = some d ∧
      ∀ o, o ≠ .live p → o ≠ .trash i → w'.view o = w.view o := by
  obtain ⟨a, v, l, hh, _, t⟩ := recovered h hids
  have hd : (run w (recover ids w)).disk (.trash i) = some d := by rw [← t, v]; exact hi
  have ht : (run w (recover ids w)).trash i = some none := by
    cases e : (run w (recover ids w)).trash i with
    | none => rw [a.gone i e] at hd; cases hd
    | some x =>
      cases x with
      | none => rfl
      | some q => exact (hh q ⟨i, e⟩).elim
  have := rollBack_safe a (by rw [l]; exact hl) (.inl ⟨ht, by simp [hd]⟩)
    (fun j _ hj => hh p ⟨j, hj⟩) 3
  obtain ⟨b, _, c, _, e⟩ := this
  exact ⟨b, by rw [show (rollBack i p).take 3 = rollBack i p from rfl] at e; rw [e (by omega), v, hi],
    fun o h1 h2 => by rw [← v]; exact c o h1 h2⟩

end Ownlab.Startup
