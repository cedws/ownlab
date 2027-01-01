/-!
# All that a program prints

`pass_on` in `ownlab-guest/src/output.rs`, which `exec` passes a program's output on with, database
backups among others. Once the program has exited, what it printed is still in a pipe, and whoever
it is for may be slow to take it. What the program has left behind may hold the pipe open, and go on
printing, for ever.
-/

namespace Ownlab.Output

/-- Bytes, and whether the program itself wrote them. -/
abbrev Bytes (α : Type) := List (Bool × α)

def own (l : Bytes α) : List α := (l.filter (·.1)).map (·.2)

theorem own_append (a b : Bytes α) : own (a ++ b) = own a ++ own b := by simp [own]

structure State (α : Type) where
  pipe : Bytes α
  sent : Bytes α
  /-- All that the program has written. -/
  wrote : List α
  exited : Bool
  /-- It is known to have exited. -/
  seen : Bool
  /-- How much was read since. -/
  late : Nat
  stopped : Bool

def State.start : State α := ⟨[], [], [], false, false, 0, false⟩

/-- The pipe holds `cap`. -/
inductive Step (cap : Nat) : State α → State α → Prop
  | write (s : State α) (b : α) : s.exited = false → s.pipe.length < cap →
      Step cap s { s with pipe := s.pipe ++ [(true, b)], wrote := s.wrote ++ [b] }
  /-- What it has left behind writes, at any time. -/
  | other (s : State α) (b : α) : s.pipe.length < cap →
      Step cap s { s with pipe := s.pipe ++ [(false, b)] }
  | exit (s : State α) : Step cap s { s with exited := true }
  | see (s : State α) : s.exited = true → s.seen = false → Step cap s { s with seen := true }
  | read (s : State α) (n : Nat) : s.stopped = false →
      Step cap s { s with
        pipe := s.pipe.drop n
        sent := s.sent ++ s.pipe.take n
        late := if s.seen then s.late + n else s.late }
  /-- Once nothing is there, or as much was read as can have been. -/
  | stop (s : State α) : s.seen = true → s.pipe = [] ∨ cap ≤ s.late →
      Step cap s { s with stopped := true }

inductive Reachable (cap : Nat) : State α → Prop
  | start : Reachable cap .start
  | step {s t : State α} : Reachable cap s → Step cap s t → Reachable cap t

structure Good (cap : Nat) (s : State α) : Prop where
  all : own (s.sent ++ s.pipe) = s.wrote
  fits : s.pipe.length ≤ cap
  exited : s.seen = true → s.exited = true
  fresh : s.seen = false → s.late = 0
  front : s.seen = true → own (s.pipe.drop (cap - s.late)) = []
  done : s.stopped = true → s.exited = true ∧ own s.pipe = []

theorem own_drop {l : Bytes α} {k m : Nat} (hk : k ≤ m) (h : own (l.drop k) = []) :
    own (l.drop m) = [] := by
  have : l.drop m = (l.drop k).drop (m - k) := by rw [List.drop_drop]; congr 1; omega
  rw [this]
  have hs := own_append ((l.drop k).take (m - k)) ((l.drop k).drop (m - k))
  rw [List.take_append_drop, h] at hs
  exact (List.append_eq_nil_iff.1 hs.symm).2

theorem good {cap : Nat} {s : State α} (h : Reachable cap s) : Good cap s := by
  induction h with
  | start => constructor <;> simp [State.start, own]
  | @step s t _ st g =>
    cases st with
    | write b he hc =>
      have hs : s.seen = false := by
        cases h : s.seen with
        | false => rfl
        | true => rw [g.exited h] at he; cases he
      refine ⟨?_, by simp; omega, g.exited, g.fresh, by simp [hs], fun h => ?_⟩
      · rw [← List.append_assoc, own_append, g.all]; rfl
      · rw [(g.done h).1] at he; cases he
    | other b hc =>
      have hf : own [(false, b)] = [] := rfl
      refine ⟨?_, by simp; omega, g.exited, g.fresh, fun h => ?_, fun h => ?_⟩
      · rw [← List.append_assoc, own_append, g.all, hf, List.append_nil]
      · simp only [List.drop_append, own_append]
        rw [g.front h, List.nil_append]
        cases (cap - s.late - s.pipe.length) <;> simp [own]
      · exact ⟨(g.done h).1, by rw [own_append, (g.done h).2, hf]; rfl⟩
    | exit => exact ⟨g.all, g.fits, fun _ => rfl, g.fresh, g.front, fun h => ⟨rfl, (g.done h).2⟩⟩
    | see he hs =>
      refine ⟨g.all, g.fits, fun _ => he, by simp, fun _ => ?_, g.done⟩
      simp only [g.fresh hs, Nat.sub_zero]
      rw [List.drop_eq_nil_of_le g.fits]; rfl
    | read n hn =>
      refine ⟨?_, by simp; have := g.fits; omega, g.exited, fun h => ?_, fun h => ?_, fun h => ?_⟩
      · rw [List.append_assoc, List.take_append_drop]; exact g.all
      · simp only at h; simp [h, g.fresh h]
      · simp only at h
        simp only [h, ite_true, List.drop_drop]
        exact own_drop (by omega) (g.front h)
      · simp only at h; rw [hn] at h; cases h
    | stop hs hd =>
      refine ⟨g.all, g.fits, g.exited, g.fresh, g.front, fun _ => ⟨g.exited hs, ?_⟩⟩
      rcases hd with hd | hd
      · simp only [hd]; rfl
      · have := g.front hs
        rwa [Nat.sub_eq_zero_of_le hd, List.drop_zero] at this

/-- **All that a program printed is passed on**, in order, before its exit code is, however slow
that is, and whatever else prints to the same place. -/
theorem all_sent {cap : Nat} {s : State α} (h : Reachable cap s) (hs : s.stopped = true) :
    own s.sent = s.wrote := by
  have g := good h
  have := g.all
  rwa [own_append, (g.done hs).2, List.append_nil] at this

/-- Until then it is the beginning of it. -/
theorem sent_prefix {cap : Nat} {s : State α} (h : Reachable cap s) : own s.sent <+: s.wrote :=
  ⟨own s.pipe, by rw [← own_append]; exact (good h).all⟩

end Ownlab.Output
