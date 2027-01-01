/-!
# Workloads that sleep (`ownlab-daemon/src/sleep.rs`)

One that nobody uses is stopped after some time, and started for the next connection.
The reconciler treats one that sleeps as one that is stopped (`Reconcile.Workload.stopped`).
Times are in seconds, and never go back.
-/

namespace Ownlab.Sleep

/-- `Use`: what is known of one workload. -/
structure Use where
  opened : Nat := 0
  /-- When it last was in use, or wasn't up. -/
  last : Nat := 0
  gen : Nat := 0
  asleep : Bool := false
  deriving DecidableEq, Repr

inductive Step
  /-- A connection comes. -/
  | opened
  /-- One ends. -/
  | closed
  /-- `ownlab start`. -/
  | wake
  /-- The reconciler looks. `idle` is none for one that isn't to sleep, and `up` is whether
  all its instances run. -/
  | pass (gen : Nat) (idle : Option Nat) (up : Bool)
  deriving DecidableEq, Repr, Inhabited

/-- `Use::pass`. -/
def Use.pass (u : Use) (gen : Nat) (idle : Option Nat) (up : Bool) (now : Nat) : Use :=
  match idle with
  | none => { u with gen, asleep := false, last := now }
  | some idle =>
    if u.asleep ∧ u.gen = gen then u
    else if up ∧ u.gen = gen ∧ u.opened = 0 then { u with asleep := decide (u.last + idle ≤ now) }
    else { u with gen, asleep := false, last := now }

def Use.step (u : Use) (now : Nat) : Step → Use
  | .opened => { u with opened := u.opened + 1, asleep := false, last := now }
  | .closed => { u with opened := u.opened - 1, last := now }
  | .wake => { u with asleep := false, last := now }
  | .pass gen idle up => u.pass gen idle up now

/-- Whether a step is a use of the workload, or finds it busy starting. -/
def Step.busy : Step → Bool
  | .pass _ _ up => !up
  | _ => true

/-- What can come about: a connection only ends after it came. `uses` are the times at which
it was in use, or not up while it was awake, and `now` the time of the last step. -/
inductive Reachable : Use → (uses : List Nat) → (now : Nat) → Prop
  | start : Reachable {} [] 0
  | step {u uses now t s} : Reachable u uses now → now ≤ t → (s = .closed → u.opened ≠ 0) →
      Reachable (u.step t s) (if s.busy ∧ (s = .opened ∨ s = .closed ∨ s = .wake ∨ u.asleep = false)
        then t :: uses else uses) t

/-- **Nothing that is in use sleeps.** -/
theorem awake_in_use {u : Use} {uses : List Nat} {now : Nat} (h : Reachable u uses now)
    (ho : u.opened ≠ 0) : u.asleep = false := by
  induction h with
  | start => rfl
  | @step u uses now t s _ _ hc ih =>
    cases s with
    | pass gen idle up =>
      simp only [Use.step, Use.pass] at ho ⊢
      split <;> grind
    | _ => simp only [Use.step] at ho ⊢ <;> grind

theorem uses_le {u : Use} {uses : List Nat} {now : Nat} (h : Reachable u uses now) :
    u.last ≤ now ∧ ∀ t ∈ uses, t ≤ u.last := by
  induction h with
  | start => simp
  | @step u uses now t s _ hle _ ih =>
    obtain ⟨h1, h2⟩ := ih
    cases s with
    | pass gen idle up =>
      simp only [Use.step, Use.pass, Step.busy]
      split <;> grind
    | _ => simp only [Use.step, Step.busy] <;> grind

/-- **A workload only falls asleep once it has been up, and nobody has used it, for as long as
it says.** -/
theorem falls_asleep {u : Use} {uses : List Nat} {now t gen : Nat} {idle : Option Nat} {up : Bool}
    (h : Reachable u uses now) (ha : u.asleep = false)
    (hs : (u.step t (.pass gen idle up)).asleep = true) :
    up = true ∧ u.opened = 0 ∧ u.gen = gen ∧ ∃ i, idle = some i ∧ ∀ s ∈ uses, s + i ≤ t := by
  have hu := (uses_le h).2
  simp only [Use.step, Use.pass] at hs
  split at hs
  · simp at hs
  · rename_i i
    split at hs
    · simp_all
    · split at hs
      · rename_i hc
        simp only [decide_eq_true_eq] at hs
        exact ⟨hc.1, hc.2.2, hc.2.1, i, rfl, fun s m => by have := hu s m; omega⟩
      · simp at hs

/-- **And then it does**, at the next look. -/
theorem does_sleep {u : Use} {t i : Nat} (ho : u.opened = 0) (hl : u.last + i ≤ t) :
    (u.step t (.pass u.gen (some i) true)).asleep = true := by
  simp only [Use.step, Use.pass]
  split <;> simp_all

/-- **A connection wakes it, and it stays awake until that ends.** -/
theorem stays_awake {u : Use} {uses : List Nat} {now t t' : Nat} {s : Step}
    (h : Reachable u uses now) (ht : now ≤ t) (ht' : t ≤ t') (hs : s ≠ .closed) :
    (u.step t .opened).asleep = false ∧ ((u.step t .opened).step t' s).asleep = false := by
  refine ⟨rfl, awake_in_use (.step (.step h ht (by simp)) ht' (by simp [hs])) ?_⟩
  cases s with
  | pass gen idle up => simp only [Use.step, Use.pass]; split <;> grind
  | closed => exact absurd rfl hs
  | _ => simp [Use.step]

/-- **One that isn't to sleep any more, or has changed, is awake.** -/
theorem awake_otherwise {u : Use} {t gen : Nat} {idle : Option Nat} {up : Bool}
    (h : idle = none ∨ u.gen ≠ gen) : (u.step t (.pass gen idle up)).asleep = false := by
  simp only [Use.step, Use.pass]
  split <;> grind

end Ownlab.Sleep
