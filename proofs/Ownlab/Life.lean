/-!
# An instance's life

`run` and `boot_and_wait_inner` in `ownlab-daemon/src/instance.rs`, and `Daemon::request_stop`:
in which order an instance is prepared, started, stopped, and cleared away, and that it may be
told to stop at any time.
-/

namespace Ownlab.Life

inductive Phase
  /-- Its image is fetched and its disks are made, until it is told to stop. -/
  | preparing
  /-- It is being started, which nothing interrupts. -/
  | booting
  | running
  /-- Its guest is asked to stop, and the VMM is killed if it doesn't. -/
  | stopping
  /-- What it had is cleared away. -/
  | clearing
  | finished
  deriving DecidableEq

structure Inst where
  phase : Phase
  /-- `stop_requested`. -/
  asked : Bool
  /-- `stop`: that it was told to, and hasn't seen it yet (`Notify` keeps one). -/
  note : Bool
  /-- Its VMM runs. -/
  vm : Bool
  /-- Its network interfaces, disks, and directory are there. -/
  things : Bool

def new : Inst := ⟨.preparing, false, false, false, true⟩

inductive Step : Inst → Inst → Prop
  /-- `request_stop`. -/
  | ask {i : Inst} : i.phase ≠ .finished → Step i { i with asked := true, note := true }
  | prepared {i : Inst} : i.phase = .preparing → i.asked = false →
      Step i { i with phase := .booting }
  /-- It was told to stop, which it sees as it waits or right after, or something is missing. -/
  | unprepared {i : Inst} : i.phase = .preparing → Step i { i with phase := .clearing }
  | started {i : Inst} : i.phase = .booting → Step i { i with phase := .running, vm := true }
  /-- Also if it was started and didn't take its identity: it is killed then. -/
  | unstarted {i : Inst} : i.phase = .booting → Step i { i with phase := .clearing }
  | told {i : Inst} : i.phase = .running → i.note = true →
      Step i { i with phase := .stopping, note := false }
  /-- Its time is over, or its guest crashed. -/
  | over {i : Inst} : i.phase = .running → Step i { i with phase := .stopping }
  | exited {i : Inst} : i.phase = .running → Step i { i with phase := .clearing, vm := false }
  | stopped {i : Inst} : i.phase = .stopping → Step i { i with phase := .clearing, vm := false }
  | cleared {i : Inst} : i.phase = .clearing → Step i { i with phase := .finished, things := false }

inductive Reachable : Inst → Prop
  | new : Reachable new
  | step {i j : Inst} : Reachable i → Step i j → Reachable j

theorem Reachable.good {i : Inst} (h : Reachable i) :
    (i.vm = true → i.phase = .running ∨ i.phase = .stopping) ∧
      (i.phase = .finished → i.things = false) ∧
      (i.asked = true → i.phase = .preparing ∨ i.phase = .booting ∨ i.phase = .running →
        i.note = true) := by
  induction h with
  | new => simp [Life.new]
  | step _ h ih =>
    obtain ⟨a, b, c⟩ := ih
    refine ⟨?_, ?_, ?_⟩ <;> cases h <;> simp_all

/-- **Once an instance has finished, nothing of it is left**: its VM doesn't run, so another
may have its volumes, addresses, and name. -/
theorem nothing_left {i : Inst} (h : Reachable i) (hf : i.phase = .finished) :
    i.vm = false ∧ i.things = false := by
  refine ⟨?_, h.good.2.1 hf⟩
  cases hv : i.vm
  · rfl
  · rcases h.good.1 hv with e | e <;> rw [hf] at e <;> cases e

/-- What is left to do. -/
def left : Phase → Nat
  | .preparing => 5 | .booting => 4 | .running => 3 | .stopping => 2 | .clearing => 1
  | .finished => 0

/-- **An instance that was told to stop does**, whenever that was: there is always something
that it does next, without waiting for its workload to end by itself. -/
theorem stops {i : Inst} (h : Reachable i) (ha : i.asked = true) (hf : i.phase ≠ .finished) :
    ∃ j, Step i j ∧ left j.phase < left i.phase ∧ j.asked = true := by
  cases hp : i.phase with
  | preparing => exact ⟨_, .unprepared hp, by simp [left], ha⟩
  | booting => exact ⟨_, .started hp, by simp [left], ha⟩
  | running => exact ⟨_, .told hp (h.good.2.2 ha (by simp [hp])), by simp [left], ha⟩
  | stopping => exact ⟨_, .stopped hp, by simp [left], ha⟩
  | clearing => exact ⟨_, .cleared hp, by simp [left], ha⟩
  | finished => exact absurd hp hf

/-- It never goes back: whatever happens, it gets closer to its end, or was told to stop. -/
theorem forward {i j : Inst} (h : Step i j) :
    left j.phase < left i.phase ∨ j = { i with asked := true, note := true } := by
  cases h with
  | ask _ => exact .inr rfl
  | _ => left; simp_all [left]

/-- **One that was told to stop before it was prepared is never started.** -/
theorem not_started {i j : Inst} (h : Step i j) (hp : i.phase = .preparing) (ha : i.asked = true) :
    j.phase = .preparing ∨ j.phase = .clearing := by
  cases h <;> simp_all

end Ownlab.Life
