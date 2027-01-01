/-!
# Reading a log while it is written

`Follower` in `ownlab-daemon/src/logfile.rs`, which `ownlab logs` reads with. Once a log is full
a new file is begun, and the one before it is kept, but not those before that (`Logs`).
-/

namespace Ownlab.Follow

/-- All files that there ever were, the newest last. Only the last two are still there. -/
abbrev Files (α : Type) := List (List α)

/-- `CappedLog::write` of one byte. -/
def put (max : Nat) (f : Files α) (b : α) : Files α :=
  match f.getLast? with
  | none => [[b]]
  | some l => if max ≤ l.length then f ++ [[b]] else f.dropLast ++ [l ++ [b]]

/-- Which file is open (it can be read to its end even once it is deleted), and how much of it
was read. -/
structure At where
  file : Nat
  pos : Nat
  deriving DecidableEq, Repr

/-- The file to go on with after `k`: the next one, or the oldest that is there. -/
def next (f : Files α) (k : Nat) : Nat := max (k + 1) (f.length - 2)

/-- `Follower::read`: what there is to read, and where that leads. -/
def read (f : Files α) : Nat → At → List α × At
  | 0, a => ([], a)
  | n + 1, a =>
    if a.pos < (f[a.file]?.getD []).length then
      ((f[a.file]?.getD []).drop a.pos, ⟨a.file, (f[a.file]?.getD []).length⟩)
    else if a.file + 1 < f.length then read f n ⟨next f a.file, 0⟩
    else ([], a)

/-- Where reading starts: with the oldest file that is there. -/
def start (f : Files α) : At := ⟨f.length - 2, 0⟩

/-- All that was written before a place. -/
def before (f : Files α) (a : At) : List α :=
  (f.take a.file).flatten ++ (f[a.file]?.getD []).take a.pos

theorem before_next {f : Files α} {a : At} (hp : (f[a.file]?.getD []).length ≤ a.pos)
    (hl : a.file + 1 < f.length) : before f ⟨a.file + 1, 0⟩ = before f a := by
  have h : a.file < f.length := by omega
  simp only [before, List.take_zero, List.append_nil]
  rw [List.take_add_one, List.flatten_append, List.take_of_length_le hp]
  simp [h]

/-- **Nothing is left out**, as long as the reader is no more than one file behind: what is
read comes right after what was read before. -/
theorem read_next (f : Files α) (n : Nat) (a : At) (hk : f.length ≤ a.file + 2) :
    before f (read f n a).2 = before f a ++ (read f n a).1 := by
  induction n generalizing a with
  | zero => simp [read]
  | succ n ih =>
    unfold read
    split
    · rename_i hp
      simp only [before, List.take_length, List.append_assoc, List.take_append_drop]
    · rename_i hp
      split
      · rename_i hl
        have hn : next f a.file = a.file + 1 := by unfold next; omega
        rw [hn, ih _ (by simp; omega), before_next (by omega) hl]
      · simp

/-- **Everything is read in the end**: once there is nothing more to read, all that was written
was. -/
theorem read_all (f : Files α) (n : Nat) (a : At) (hk : f.length ≤ a.file + 2)
    (hf : f.length ≤ a.file + n) (hn : 0 < n) (ha : a.file < f.length)
    (h : (read f n a).1 = []) : before f a = f.flatten := by
  induction n generalizing a with
  | zero => omega
  | succ n ih =>
    unfold read at h
    split at h
    · rename_i hp
      have := congrArg List.length h
      simp only [List.length_drop, List.length_nil] at this
      omega
    · rename_i hp
      split at h
      · rename_i hl
        have hx : next f a.file = a.file + 1 := by unfold next; omega
        rw [hx] at h
        rw [← before_next (by omega) hl]
        exact ih ⟨a.file + 1, 0⟩ (by simp; omega) (by simp; omega) (by omega) hl h
      · rename_i hl
        have he : a.file + 1 = f.length := by omega
        have : f.take (a.file + 1) = f := by rw [he]; exact List.take_length
        have hf : f.flatten = (f.take a.file).flatten ++ f[a.file]?.getD [] := by
          conv => lhs; rw [← this, List.take_add_one, List.flatten_append]
          simp [ha]
        rw [hf, before, List.take_of_length_le (Nat.le_of_not_lt hp)]

/-- What was written stays where it is: a place that was reached is the same after more is. -/
theorem put_before (max : Nat) (f : Files α) (b : α) (a : At) (ha : a.file < f.length)
    (hp : a.pos ≤ (f[a.file]?.getD []).length) : before (put max f b) a = before f a := by
  unfold put
  split
  · rename_i h; simp at h; subst h; simp at ha
  · rename_i l h
    split
    · simp only [before]
      rw [List.take_append_of_le_length (by omega), List.getElem?_append_left ha]
    · obtain ⟨g, rfl⟩ : ∃ g, f = g ++ [l] := by
        rw [List.getLast?_eq_some_iff] at h; exact h
      simp only [List.length_append, List.length_cons, List.length_nil] at ha
      simp only [before, List.dropLast_concat]
      rw [List.take_append_of_le_length (by omega), List.take_append_of_le_length (by omega)]
      by_cases hk : a.file < g.length
      · rw [List.getElem?_append_left hk, List.getElem?_append_left hk]
      · have hk : a.file = g.length := by omega
        simp only [hk, List.getElem?_concat_length, Option.getD_some] at hp ⊢
        rw [List.take_append_of_le_length hp]

end Ownlab.Follow
