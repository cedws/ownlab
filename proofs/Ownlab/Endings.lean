/-!
# How an instance ended

`unexpected` and `verdict` in `ownlab-daemon/src/instance.rs`. Whether a workload is
restarted, and what is said of a job's run, goes by this.
-/

namespace Ownlab.Endings

inductive State
  | exited | failed
  deriving DecidableEq, Repr

inductive Run
  | succeeded | failed | timedOut | cancelled
  deriving DecidableEq, Repr

/-- `unexpected`: the exit code that a container's guest gave before it powered off, or that
it ended without being told to and without one, which is an error. -/
def reported (crashed onItsOwn : Bool) (code : Option Int) : Except Unit (Option Int) :=
  if crashed || (onItsOwn && code.isNone) then .error () else .ok code

structure End where
  code : Option Int
  /-- It failed by itself, whatever the code. -/
  error : Bool
  stopRequested : Bool
  timedOut : Bool

/-- `verdict`. -/
def verdict (e : End) : State × Run :=
  (if e.code = some 0 ∨ (e.stopRequested ∧ ¬e.error ∧ ¬e.timedOut) then .exited else .failed,
   if e.timedOut then .timedOut
   else if e.code = some 0 then .succeeded
   else if e.stopRequested ∧ ¬e.error then .cancelled
   else .failed)

/-- How a container ended, from what is known of its guest. -/
def container (crashed onItsOwn stopRequested timedOut : Bool) (code : Option Int) : End :=
  match reported crashed onItsOwn code with
  | .ok c => ⟨c, false, stopRequested, timedOut⟩
  | .error _ => ⟨none, true, stopRequested, timedOut⟩

/-- **A run succeeded if and only if its workload said so**, in time, and the guest didn't
crash after. -/
theorem succeeded_iff (crashed own stop late : Bool) (code : Option Int) :
    (verdict (container crashed own stop late code)).2 = .succeeded ↔
      code = some 0 ∧ crashed = false ∧ late = false := by
  cases crashed <;> cases own <;> cases stop <;> cases late <;>
    rcases code with _ | c <;> simp [verdict, container, reported]

/-- **A guest that crashed failed**, also if it was being stopped: `on-failure` restarts it. -/
theorem crash_fails (own stop : Bool) (code : Option Int) :
    verdict (container true own stop false code) = (.failed, .failed) := by
  cases own <;> cases stop <;> simp [verdict, container, reported]

/-- So did one that was gone without a word, unless it was told to stop. -/
theorem gone_fails (stop : Bool) :
    verdict (container false true stop false none) = (.failed, .failed) := by
  cases stop <;> simp [verdict, container, reported]

/-- What is said of the run and of its instance agrees. -/
theorem agree (e : End) : ((verdict e).2 = .succeeded → (verdict e).1 = .exited) ∧
    ((verdict e).2 = .failed → (verdict e).1 = .failed) ∧
    ((verdict e).2 = .cancelled → (verdict e).1 = .exited) := by
  obtain ⟨code, error, stop, late⟩ := e
  cases error <;> cases stop <;> cases late <;> by_cases h : code = some 0 <;> simp [verdict, h]

end Ownlab.Endings
