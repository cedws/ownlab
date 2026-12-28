/-!
# Logs that don't fill the disk

`CappedLog` and `tail` in `ownlab-daemon/src/logfile.rs`.
-/

namespace Ownlab.Logs

/-- `console.log`, and `console.log.1`. -/
structure Log (α : Type) where
  now : List α
  before : List α
  deriving Repr

/-- `CappedLog::write` of one byte. That it writes as many at once as there is room for
makes no difference. -/
def put (max : Nat) (l : Log α) (b : α) : Log α :=
  if max ≤ l.now.length then ⟨[b], l.now⟩ else ⟨l.now ++ [b], l.before⟩

def write (max : Nat) (l : Log α) (data : List α) : Log α := data.foldl (put max) l

/-- The last `n`. -/
def last (n : Nat) (l : List α) : List α := l.drop (l.length - n)

/-- `tail`: of the file that is written to, and then of the one before it, if there is
room. -/
def tail (n : Nat) (l : Log α) : List α := last (n - (last n l.now).length) l.before ++ last n l.now

/-- What holds of the files once `all` was written. -/
structure Good (max : Nat) (l : Log α) (all : List α) : Prop where
  small : l.now.length ≤ max
  /-- The older file is a full one, unless there is none. -/
  full : l.before.length = max ∨ l.before = [] ∧ l.now = all
  newest : ∃ gone, all = gone ++ (l.before ++ l.now)

theorem put_good {max : Nat} (hm : 0 < max) {l : Log α} {all : List α} (h : Good max l all)
    (b : α) : Good max (put max l b) (all ++ [b]) := by
  obtain ⟨gone, hg⟩ := h.newest
  unfold put
  split
  · rename_i hf
    refine ⟨by simp; omega, .inl (Nat.le_antisymm h.small hf), gone ++ l.before, ?_⟩
    simp [hg]
  · rename_i hf
    refine ⟨by simp; omega, ?_, gone, by simp [hg]⟩
    rcases h.full with h' | ⟨h1, h2⟩
    · exact .inl h'
    · exact .inr ⟨h1, by simp [h2]⟩

theorem write_good {max : Nat} (hm : 0 < max) (data : List α) {l : Log α} {all : List α}
    (h : Good max l all) : Good max (write max l data) (all ++ data) := by
  induction data generalizing l all with
  | nil => simpa [write] using h
  | cons b data ih =>
    have := ih (put_good hm h b)
    simpa [write] using this

theorem empty_good (max : Nat) : Good max (⟨[], []⟩ : Log α) [] :=
  ⟨by simp, .inr ⟨rfl, rfl⟩, [], rfl⟩

/-- **An instance's log takes no more than twice the limit**, however much it prints. -/
theorem capped {max : Nat} (hm : 0 < max) (data : List α) :
    let l := write max ⟨[], []⟩ data
    l.now.length ≤ max ∧ l.before.length ≤ max := by
  have h := write_good hm data (empty_good max)
  refine ⟨h.small, ?_⟩
  rcases h.full with h' | h'
  · omega
  · simp [h'.1]

theorem last_append (n : Nat) (a b : List α) :
    last n (a ++ b) = last (n - b.length) a ++ last n b := by
  unfold last
  rw [List.length_append, List.drop_append]
  congr 1
  · by_cases h : b.length ≤ n
    · congr 1; omega
    · rw [List.drop_eq_nil_of_le (by omega), List.drop_eq_nil_of_le (by omega)]
  · congr 1; omega

theorem tail_eq (n : Nat) (l : Log α) : tail n l = last n (l.before ++ l.now) := by
  rw [last_append, tail]
  congr 2
  unfold last
  rw [List.length_drop]
  omega

/-- **The end of what was printed is always there**, right after the files were changed,
too: what is read is the last of it, in order, and as much as was asked for. The reason
why a guest failed and its exit code are read like this. -/
theorem tail_spec {max n : Nat} (hm : 0 < max) (hn : n ≤ max) (data : List α) :
    tail n (write max ⟨[], []⟩ data) = last n data := by
  have h := write_good hm data (empty_good max)
  simp only [List.nil_append] at h
  rw [tail_eq]
  obtain ⟨gone, hg⟩ := h.newest
  rcases h.full with hf | ⟨h1, h2⟩
  · generalize hk : (write max ⟨[], []⟩ data).before ++ (write max ⟨[], []⟩ data).now = kept at hg
    have : n ≤ kept.length := by rw [← hk, List.length_append]; omega
    rw [hg, last_append, Nat.sub_eq_zero_of_le this]
    simp [last]
  · rw [h1, h2]; rfl

end Ownlab.Logs
