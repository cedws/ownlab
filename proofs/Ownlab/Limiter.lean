/-!
# Limits on open flows (`ownlab-net/src/limit.rs`)

One busy instance can't take what others need. The limiter counts in a map from
client to its open slots; `slots` is what those counts are about, one entry for
each `Slot` that hasn't been dropped.
-/

namespace Ownlab.Limiter

variable {Client : Type} [DecidableEq Client]

/-- The hash map: at most one entry for each client. -/
abbrev Counts (Client : Type) := List (Client × Nat)

def get (m : Counts Client) (c : Client) : Nat :=
  match m with
  | [] => 0
  | (d, n) :: m => if d = c then n else get m c

def set (m : Counts Client) (c : Client) (n : Nat) : Counts Client :=
  match m with
  | [] => [(c, n)]
  | (d, k) :: m => if d = c then (c, n) :: m else (d, k) :: set m c n

def remove (m : Counts Client) (c : Client) : Counts Client := m.filter (·.1 ≠ c)

def total (m : Counts Client) : Nat := (m.map (·.2)).sum

/-- `Limiter::acquire`. -/
def acquire (limit perClient : Nat) (m : Counts Client) (c : Client) : Option (Counts Client) :=
  if get m c ≥ perClient ∨ total m ≥ limit then none else some (set m c (get m c + 1))

/-- `Slot::drop`. -/
def release (m : Counts Client) (c : Client) : Counts Client :=
  if get m c - 1 = 0 then remove m c else set m c (get m c - 1)

/-- What can come about: slots are acquired, and those that are open dropped. -/
inductive Reachable (limit perClient : Nat) : Counts Client → List Client → Prop
  | start : Reachable limit perClient [] []
  | acquire {m m' slots c} : Reachable limit perClient m slots →
      acquire limit perClient m c = some m' → Reachable limit perClient m' (c :: slots)
  | drop {m slots c} : Reachable limit perClient m slots → c ∈ slots →
      Reachable limit perClient (release m c) (slots.erase c)

theorem get_set (m : Counts Client) (c d : Client) (n : Nat) :
    get (set m c n) d = if d = c then n else get m d := by
  induction m with
  | nil => simp [set, get, eq_comm]
  | cons e m ih => obtain ⟨e, k⟩ := e; simp only [set]; split <;> simp only [get] <;> grind

theorem get_remove (m : Counts Client) (c d : Client) :
    get (remove m c) d = if d = c then 0 else get m d := by
  induction m with
  | nil => simp [remove, get]
  | cons e m ih =>
    obtain ⟨e, k⟩ := e
    simp only [remove, List.filter_cons] at ih ⊢
    split <;> simp only [get] <;> grind

theorem total_set (m : Counts Client) (c : Client) (n : Nat) :
    total (set m c n) + get m c = total m + n := by
  induction m with
  | nil => simp [set, get, total]
  | cons e m ih =>
    obtain ⟨e, k⟩ := e
    simp only [set, get, total] at ih ⊢
    split <;> simp <;> omega

theorem total_remove {m : Counts Client} (h : (m.map (·.1)).Nodup) (c : Client) :
    total (remove m c) + get m c = total m := by
  induction m with
  | nil => rfl
  | cons e m ih =>
    obtain ⟨e, k⟩ := e
    simp only [List.map_cons, List.nodup_cons] at h
    have ih := ih h.2
    simp only [remove, total, get, List.filter_cons] at ih ⊢
    by_cases he : e = c
    · subst he
      have : m.filter (·.1 ≠ e) = m := by
        refine List.filter_eq_self.mpr fun x hx => ?_
        simp only [ne_eq, decide_not, Bool.not_eq_true', decide_eq_false_iff_not]
        exact fun hx' => h.1 (hx' ▸ List.mem_map_of_mem hx)
      simp only [ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ↓reduceIte, this]
      simp; omega
    · simp only [ne_eq, he, not_false_eq_true, decide_true, ↓reduceIte, List.map_cons,
        List.sum_cons] at ih ⊢
      omega

theorem keys_set {m : Counts Client} (h : (m.map (·.1)).Nodup) (c : Client) (n : Nat) :
    ((set m c n).map (·.1)).Nodup ∧ ∀ x ∈ (set m c n).map (·.1), x ∈ m.map (·.1) ∨ x = c := by
  induction m with
  | nil => simp [set]
  | cons e m ih =>
    obtain ⟨e, k⟩ := e
    simp only [List.map_cons, List.nodup_cons] at h
    have ih := ih h.2
    simp only [set]
    split
    · rename_i he; subst he; simp only [List.map_cons, List.nodup_cons]; grind
    · simp only [List.map_cons, List.nodup_cons, List.mem_cons]; grind

theorem positive_set {m : Counts Client} {c : Client} {n : Nat} (h : ∀ e ∈ m, 0 < e.2)
    (hn : 0 < n) : ∀ e ∈ set m c n, 0 < e.2 := by
  induction m with
  | nil => simpa [set] using hn
  | cons e m ih =>
    simp only [List.mem_cons, forall_eq_or_imp] at h
    obtain ⟨e, k⟩ := e
    simp only [set]
    split <;> simp only [List.mem_cons, forall_eq_or_imp]
    · exact ⟨hn, h.2⟩
    · exact ⟨h.1, ih h.2⟩

/-- The counts are right: of each client, of all, and nothing is kept for clients
without open slots. -/
structure Right (limit perClient : Nat) (m : Counts Client) (slots : List Client) : Prop where
  each : ∀ c, get m c = slots.count c
  all : total m = slots.length
  keys : (m.map (·.1)).Nodup
  positive : ∀ e ∈ m, 0 < e.2
  within : slots.length ≤ limit
  fair : ∀ c, slots.count c ≤ perClient

theorem reachable_right {limit perClient : Nat} {m : Counts Client} {slots : List Client}
    (h : Reachable limit perClient m slots) : Right limit perClient m slots := by
  induction h with
  | start => exact ⟨by simp [get], rfl, by simp, by simp, by simp, by simp⟩
  | @acquire m m' slots c _ hacq ih =>
    unfold acquire at hacq
    split at hacq
    · simp at hacq
    · rename_i hfree
      simp only [not_or, Nat.not_le, ge_iff_le] at hfree
      simp only [Option.some.injEq] at hacq
      subst hacq
      have h1 := ih.each c
      have h2 := ih.all
      have h3 := total_set m c (get m c + 1)
      refine ⟨fun d => ?_, ?_, (keys_set ih.keys ..).1, positive_set ih.positive (by omega), ?_,
        fun d => ?_⟩
      · rw [get_set, List.count_cons, ← ih.each d]; grind
      · simp only [List.length_cons]; omega
      · simp only [List.length_cons]; omega
      · have := ih.fair d
        rw [List.count_cons]; grind
  | @drop m slots c _ hc ih =>
    have h1 := ih.each c
    have h2 := ih.all
    have hpos : 0 < slots.count c := List.count_pos_iff.mpr hc
    have hlen : (slots.erase c).length = slots.length - 1 := List.length_erase_of_mem hc
    have hcount (d : Client) : (slots.erase c).count d = slots.count d - if d = c then 1 else 0 := by
      rw [List.count_erase]; grind
    have hfair (d : Client) : (slots.erase c).count d ≤ perClient := by
      have := ih.fair d; rw [hcount]; omega
    have hwithin := ih.within
    unfold release
    split
    · have h3 := total_remove ih.keys c
      refine ⟨fun d => ?_, by omega, ?_, ?_, by omega, hfair⟩
      · rw [get_remove, hcount, ← ih.each d]; grind
      · exact ih.keys.sublist (List.filter_sublist.map _)
      · exact fun e he => ih.positive e (List.mem_filter.mp he).1
    · have h3 := total_set m c (get m c - 1)
      refine ⟨fun d => ?_, by omega, (keys_set ih.keys ..).1, positive_set ih.positive (by omega),
        by omega, hfair⟩
      rw [get_set, hcount, ← ih.each d]; grind

section
variable {limit perClient : Nat} {m : Counts Client} {slots : List Client}
  (h : Reachable limit perClient m slots)
include h

/-- **Never more open than the limits say**, of all clients or of one. -/
theorem limits_hold : slots.length ≤ limit ∧ ∀ c, slots.count c ≤ perClient :=
  ⟨(reachable_right h).within, (reachable_right h).fair⟩

/-- **A client is refused only at one of the limits**, so while others are at
theirs it still gets its own. -/
theorem refused_iff (c : Client) :
    acquire limit perClient m c = none ↔ perClient ≤ slots.count c ∨ limit ≤ slots.length := by
  have := reachable_right h
  simp only [acquire, this.each, this.all, ge_iff_le, ite_eq_left_iff, reduceCtorEq, imp_false,
    Classical.not_not]

/-- **Dropping a slot never counts below zero** (`*n -= 1` doesn't overflow). -/
theorem no_underflow {c : Client} (hc : c ∈ slots) : 0 < get m c := by
  rw [(reachable_right h).each]
  exact List.count_pos_iff.mpr hc

/-- **Nothing leaks**: with all slots dropped the map is empty. -/
theorem no_leak (hs : slots = []) : m = [] := by
  have := reachable_right h
  cases m with
  | nil => rfl
  | cons e m =>
    have h1 := this.positive e (by simp)
    have h2 := this.all
    simp [total, hs] at h2
    omega

end

end Ownlab.Limiter
