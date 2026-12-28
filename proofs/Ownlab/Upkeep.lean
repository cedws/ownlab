/-!
# Old backups, and volumes that grow

`outdated` in `ownlab-daemon/src/databases/backup.rs`, `outgrown` in `grow.rs`, and
`VolumeStore::ensure` in `ownlab-storage`.
-/

namespace Ownlab.Upkeep

inductive Status
  | running | succeeded | failed
  deriving DecidableEq, Repr

structure Backup where
  id : String
  db : String
  /-- Taken by its schedule, not by hand or before a restore. -/
  scheduled : Bool
  status : Status
  started : Nat
  deriving DecidableEq, Repr

/-- The scheduled backups of a database that ended like this, the newest first. -/
def scheduled (all : List Backup) (db : String) (s : Status) : List Backup :=
  (all.filter fun b => b.db == db && b.scheduled && b.status == s).mergeSort
    fun a b => decide (b.started ≤ a.started)

def outdated (all : List Backup) (db : String) (keep : Nat) : List Backup :=
  (scheduled all db .succeeded).drop (max keep 1) ++ (scheduled all db .failed).drop 5

theorem mem_scheduled {all : List Backup} {db : String} {s : Status} {b : Backup} :
    b ∈ scheduled all db s ↔ b ∈ all ∧ b.db = db ∧ b.scheduled = true ∧ b.status = s := by
  simp [scheduled, List.mem_mergeSort, List.mem_filter, and_assoc]

/-- **Only scheduled backups of that database are deleted**, and none that is being
taken. -/
theorem outdated_only {all : List Backup} {db : String} {keep : Nat} {b : Backup}
    (h : b ∈ outdated all db keep) :
    b ∈ all ∧ b.db = db ∧ b.scheduled = true ∧ b.status ≠ .running := by
  rcases List.mem_append.1 h with h | h <;>
    obtain ⟨a, c, d, e⟩ := mem_scheduled.1 (List.mem_of_mem_drop h) <;>
    exact ⟨a, c, d, by simp [e]⟩

/-- **For each good backup that is deleted, as many newer good ones are left as are to
be kept**, at least one, however many have failed since. -/
theorem newer_left {all : List Backup} (hn : all.Nodup) {db : String} {keep : Nat} {b : Backup}
    (h : b ∈ outdated all db keep) (hs : b.status = .succeeded) :
    ∃ left : List Backup, left.length = max keep 1 ∧ left.Nodup ∧ ∀ a ∈ left,
      a ∈ all ∧ a ∉ outdated all db keep ∧ a.db = db ∧ a.status = .succeeded ∧
        b.started ≤ a.started := by
  have hb : b ∈ (scheduled all db .succeeded).drop (max keep 1) := by
    rcases List.mem_append.1 h with h | h
    · exact h
    · have := (mem_scheduled.1 (List.mem_of_mem_drop h)).2.2.2
      rw [hs] at this; cases this
  have hnod : (scheduled all db .succeeded).Nodup :=
    (List.mergeSort_perm _ _).nodup_iff.2 (hn.filter _)
  have hsort : (scheduled all db .succeeded).Pairwise fun a b => b.started ≤ a.started := by
    have := List.pairwise_mergeSort (le := fun a b : Backup => decide (b.started ≤ a.started))
      (by simp only [decide_eq_true_eq]; omega) (by simp only [Bool.or_eq_true, decide_eq_true_eq]; omega)
      (all.filter fun b => b.db == db && b.scheduled && b.status == .succeeded)
    simpa [scheduled] using this
  generalize hl : scheduled all db .succeeded = l at *
  have hsplit := List.take_append_drop (max keep 1) l
  rw [← hsplit, List.pairwise_append] at hsort
  rw [← hsplit, List.nodup_append] at hnod
  refine ⟨l.take (max keep 1), ?_, hnod.1, fun a ha => ?_⟩
  · rw [List.length_take]
    have := List.length_pos_of_mem hb
    rw [List.length_drop] at this; omega
  · have hal : a ∈ scheduled all db .succeeded := hl ▸ List.mem_of_mem_take ha
    obtain ⟨m, e, _, f⟩ := mem_scheduled.1 hal
    refine ⟨m, ?_, e, f, hsort.2.2 a ha b hb⟩
    intro ho
    unfold outdated at ho
    rcases List.mem_append.1 ho with ho | ho
    · rw [hl] at ho; exact hnod.2.2 a ha a ho rfl
    · have := (mem_scheduled.1 (List.mem_of_mem_drop ho)).2.2.2
      rw [f] at this; cases this

/-! ## Growing -/

def sectors (size : Nat) : Nat := (size + 511) / 512 * 512

/-- `outgrown`, for one volume: what its disk is to be resized to, if at all. -/
def outgrown (disk wanted : Nat) : Option Nat :=
  if disk < sectors wanted then some (sectors wanted) else none

/-- What it is then noted to have. -/
def noted (disk wanted : Nat) : Nat := (outgrown disk wanted).getD disk

/-- `grow` compares with the file, which may be larger by then. -/
def grow (file size : Nat) : Nat := if size < file then file else size

/-- `VolumeStore::ensure`, of a volume that has an image. -/
def ensure (file size : Nat) : Nat := if file < size then size else file

/-- **A volume never gets smaller**, which would cut off what is in it, whatever sizes it
is given, and in whatever order they are seen to. -/
theorem never_shrinks (file size : Nat) : file ≤ grow file size ∧ file ≤ ensure file size := by
  unfold grow ensure; constructor <;> split <;> omega

/-- It gets as large as it is to be, in whole sectors, and is asked to once. -/
theorem outgrown_spec (disk wanted : Nat) : wanted ≤ noted disk wanted ∧ disk ≤ noted disk wanted ∧
    outgrown (noted disk wanted) wanted = none ∧
    ∀ size, outgrown disk wanted = some size → disk < size ∧ size % 512 = 0 ∧ size < wanted + 512 := by
  have h : wanted ≤ sectors wanted ∧ sectors wanted < wanted + 512 ∧ sectors wanted % 512 = 0 := by
    unfold sectors; omega
  unfold noted outgrown
  by_cases hd : disk < sectors wanted
  · simp only [hd, ↓reduceIte, Option.getD_some, Nat.lt_irrefl, Option.some.injEq]
    exact ⟨h.1, by omega, trivial, fun s e => e ▸ ⟨hd, h.2.2, h.2.1⟩⟩
  · simp only [hd, ↓reduceIte, Option.getD_none]
    exact ⟨by omega, Nat.le_refl _, trivial, by simp⟩

end Ownlab.Upkeep
