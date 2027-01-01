/-!
# Small things: restart delays, sizes, names, patterns

`backoff` in `ownlab-sched`, `exact` in `ownlab-api/src/size.rs`, `Name` in
`ownlab-api/src/name.rs`.
-/

namespace Ownlab

/-! ## Restart delays -/

/-- `backoff`, in seconds. -/
def backoff (restarts : Nat) : Nat := min (1 <<< min restarts 6) 60

theorem backoff_eq (n : Nat) : backoff n = min (2 ^ n) 60 := by
  unfold backoff
  rw [Nat.one_shiftLeft]
  by_cases h : n ≤ 6
  · rw [Nat.min_eq_left h]
  · have h1 : 2 ^ 6 ≤ 2 ^ n := Nat.pow_le_pow_right (by omega) (by omega)
    have h2 : min n 6 = 6 := by omega
    rw [h2]
    omega

/-- **Between a second and a minute, and never shorter after another restart.** -/
theorem backoff_bounds (n : Nat) : 1 ≤ backoff n ∧ backoff n ≤ 60 ∧ backoff n ≤ backoff (n + 1) := by
  have h1 : 0 < 2 ^ n := Nat.two_pow_pos n
  rw [backoff_eq, backoff_eq, Nat.pow_succ]
  omega

/-! ## Sizes -/

/-- The units sizes are written in, in the order they are tried. -/
def units : List (String × Nat) :=
  [("TiB", 2 ^ 40), ("GiB", 2 ^ 30), ("MiB", 2 ^ 20), ("KiB", 2 ^ 10),
   ("TB", 10 ^ 12), ("GB", 10 ^ 9), ("MB", 10 ^ 6), ("KB", 10 ^ 3)]

/-- `Iterator::min_by_key`: the first of the least. -/
def minBy (key : String × Nat → Nat) : List (String × Nat) → Option (String × Nat)
  | [] => none
  | x :: xs =>
    match minBy key xs with
    | none => some x
    | some y => if key x ≤ key y then some x else some y

/-- `exact`: a number and a unit's name and size. -/
def exact (n : Nat) : Nat × String × Nat :=
  match minBy (n / ·.2) (units.filter fun u => n != 0 && n % u.2 == 0) with
  | some u => (n / u.2, u.1, u.2)
  | none => (n, "B", 1)

theorem minBy_spec {key : String × Nat → Nat} {l : List (String × Nat)} {x : String × Nat}
    (h : minBy key l = some x) : x ∈ l ∧ ∀ y ∈ l, key x ≤ key y := by
  induction l generalizing x with
  | nil => simp [minBy] at h
  | cons a l ih =>
    unfold minBy at h
    split at h
    · rename_i hn
      have : l = [] := by
        cases l with
        | nil => rfl
        | cons b l => unfold minBy at hn; split at hn <;> grind
      simp_all
    · rename_i y hy
      obtain ⟨h1, h2⟩ := ih hy
      split at h <;> simp only [Option.some.injEq] at h <;> subst h
      · exact ⟨by simp, by simp; exact fun a b hab => Nat.le_trans ‹_› (h2 _ hab)⟩
      · exact ⟨by simp [h1], by simp; exact ⟨by omega, fun a b hab => h2 _ hab⟩⟩

/-- **A written size is the size**: the number times the unit is exactly `n`. -/
theorem exact_value (n : Nat) : (exact n).1 * (exact n).2.2 = n := by
  unfold exact
  split
  · rename_i u h
    have hu := (minBy_spec h).1
    simp only [List.mem_filter, Bool.and_eq_true, beq_iff_eq] at hu
    exact Nat.div_mul_cancel (Nat.dvd_of_mod_eq_zero hu.2.2)
  · simp

/-- It is written in a unit the parser knows, or bytes. -/
theorem exact_unit (n : Nat) : (exact n).2 ∈ ("B", 1) :: units := by
  unfold exact
  split
  · rename_i u h
    have := (minBy_spec h).1
    exact List.mem_cons_of_mem _ (List.mem_filter.mp this).1
  · simp

/-! ## Names -/

def isLower (c : Char) : Bool := 'a' ≤ c && c ≤ 'z'
def isDigit (c : Char) : Bool := '0' ≤ c && c ≤ '9'

/-- `Name::from_str` accepts it. Characters stand for bytes in the length check:
names with any others are refused anyway. -/
def validName (s : List Char) : Bool :=
  match s with
  | [] => false
  | first :: _ =>
    s.length ≤ 63 && isLower first && s.getLast? != some '-' &&
      s.all fun c => isLower c || isDigit c || c == '-'

theorem valid_no_separator {s : List Char} (h : validName s = true) : '/' ∉ s ∧ '.' ∉ s := by
  unfold validName at h
  split at h
  · simp at h
  · simp only [Bool.and_eq_true] at h
    have hall := List.all_eq_true.mp h.2
    exact ⟨fun hm => absurd (hall _ hm) (by decide), fun hm => absurd (hall _ hm) (by decide)⟩

theorem split_unique {sep : Char} {a a' b b' : List Char} (h : sep ∉ a) (h' : sep ∉ a')
    (heq : a ++ sep :: b = a' ++ sep :: b') : a = a' ∧ b = b' := by
  induction a generalizing a' with
  | nil =>
    cases a' with
    | nil => simpa using heq
    | cons c a' =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at heq
      exact absurd (by simp [heq.1]) h'
  | cons c a ih =>
    cases a' with
    | nil =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at heq
      exact absurd (by simp [heq.1]) h
    | cons d a' =>
      simp only [List.cons_append, List.cons.injEq, List.mem_cons, not_or] at heq h h'
      have := ih h.2 h'.2 heq.2
      simp_all

/-- **`project/name` tells the two apart**: as a path or a key of the store, no
two resources are the same, and neither part can reach outside its place. -/
theorem path_unique {p n p' n' : List Char} (hp : validName p = true) (hp' : validName p' = true)
    (h : p ++ '/' :: n = p' ++ '/' :: n') : p = p' ∧ n = n' :=
  split_unique (valid_no_separator hp).1 (valid_no_separator hp').1 h

/-- **So does `workload.project.ownlab.internal`.** -/
theorem dns_unique {suffix w p w' p' : List Char} (hw : validName w = true)
    (hp : validName p = true) (hw' : validName w' = true) (hp' : validName p' = true)
    (h : w ++ '.' :: (p ++ '.' :: suffix) = w' ++ '.' :: (p' ++ '.' :: suffix)) :
    w = w' ∧ p = p' := by
  obtain ⟨h1, h2⟩ := split_unique (valid_no_separator hw).2 (valid_no_separator hw').2 h
  exact ⟨h1, (split_unique (valid_no_separator hp).2 (valid_no_separator hp').2 h2).1⟩

/-! ## Whose turn it is to get a connection (`ownlab-daemon/src/tailscale/relay.rs`) -/

/-- The target, and the count for the next one. -/
def turn (targets : List α) (next : Nat) : Option α × Nat :=
  match targets[next % targets.length]? with
  | some t => (some t, next + 1)
  | none => (none, next)

/-- **A connection goes to an instance that the workload has now**, if it has any. -/
theorem turn_mem {l : List α} (h : l ≠ []) (n : Nat) :
    ∃ t ∈ l, turn l n = (some t, n + 1) := by
  have hp : n % l.length < l.length := Nat.mod_lt _ (List.length_pos_iff.2 h)
  exact ⟨l[n % l.length], List.getElem_mem hp, by simp [turn, List.getElem?_eq_getElem hp]⟩

/-- **Each of them gets one** of as many connections as there are instances. -/
theorem turn_all {l : List α} {t : α} (h : t ∈ l) (n : Nat) :
    ∃ k < l.length, (turn l (n + k)).1 = some t := by
  obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem h
  have hm := Nat.mod_lt n (show 0 < l.length by omega)
  refine ⟨(i + (l.length - n % l.length)) % l.length, Nat.mod_lt _ (by omega), ?_⟩
  have : (n + (i + (l.length - n % l.length)) % l.length) % l.length = i := by
    have e : n % l.length + (i + (l.length - n % l.length)) = i + l.length := by omega
    rw [Nat.add_mod_mod, ← Nat.mod_add_mod, e, Nat.add_mod_right, Nat.mod_eq_of_lt hi]
  simp [turn, this, List.getElem?_eq_getElem hi]

/-! ## What keeps a project from being deleted (`left_in` in `ownlab-daemon/src/api.rs`) -/

inductive Kind
  | workload | database | volume | bucket | secret | trashed | snapshot | backup
  deriving DecidableEq, Repr, Inhabited

def Kind.all : List Kind :=
  [.workload, .database, .volume, .bucket, .secret, .trashed, .snapshot, .backup]

def Kind.word : Kind → String
  | .workload => "workload" | .database => "database" | .volume => "volume"
  | .bucket => "bucket" | .secret => "secret" | .trashed => "trashed item"
  | .snapshot => "snapshot" | .backup => "database backup"

/-- Something in a project, and whether it is part of a database that is counted itself. -/
abbrev Item := Kind × Bool

def counted : Item → Bool
  | (.workload, part) | (.volume, part) | (.secret, part) => !part
  | _ => true

def left (p : List Item) : List (Nat × Kind) :=
  (Kind.all.map fun k => ((p.filter fun x => x.1 = k ∧ counted x = true).length, k)).filter
    fun x => 0 < x.1

/-- **A project is only deleted once nothing is in it** but parts of databases, and then there is no
database either. -/
theorem left_nil {p : List Item} : left p = [] ↔ ∀ x ∈ p, counted x = false := by
  simp only [left, List.filter_eq_nil_iff, List.mem_map, decide_eq_true_eq, Nat.not_lt,
    Nat.le_zero, forall_exists_index, and_imp]
  constructor
  · intro h x hx
    have := h _ x.1 (by cases x.1 <;> simp [Kind.all]) rfl
    simp only [List.length_eq_zero_iff, List.filter_eq_nil_iff] at this
    have := this x hx
    cases hc : counted x <;> simp_all
  · rintro h _ k _ rfl
    simp only [List.length_eq_zero_iff, List.filter_eq_nil_iff]
    intro x hx
    simp [h x hx]

theorem left_database {p : List Item} (h : left p = []) (b : Bool) : (Kind.database, b) ∉ p :=
  fun hm => by have := left_nil.1 h _ hm; simp [counted] at this

end Ownlab
