/-!
# Limits on open flows (`ownlab-net/src/limit.rs`)

One busy instance can't take what others need, nor can one project, however many
instances it has. The limiter counts in two maps, from client and from project to
the open slots; `slots` is what those counts are about, one entry for each `Slot`
that hasn't been dropped.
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

/-- `release`. -/
def release (m : Counts Client) (c : Client) : Counts Client :=
  if get m c - 1 = 0 then remove m c else set m c (get m c - 1)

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

theorem right_start {limit perClient : Nat} : Right limit perClient ([] : Counts Client) [] :=
  ⟨by simp [get], rfl, by simp, by simp, by simp, by simp⟩

theorem right_acquire {limit perClient : Nat} {m : Counts Client} {slots : List Client}
    (ih : Right limit perClient m slots) (c : Client) (h1 : get m c < perClient)
    (h2 : total m < limit) : Right limit perClient (set m c (get m c + 1)) (c :: slots) := by
  have e1 := ih.each c
  have e2 := ih.all
  have e3 := total_set m c (get m c + 1)
  refine ⟨fun d => ?_, ?_, (keys_set ih.keys ..).1, positive_set ih.positive (by omega), ?_,
    fun d => ?_⟩
  · rw [get_set, List.count_cons, ← ih.each d]; grind
  · simp only [List.length_cons]; omega
  · simp only [List.length_cons]; omega
  · have := ih.fair d
    rw [List.count_cons]; grind

theorem right_release {limit perClient : Nat} {m : Counts Client} {slots : List Client}
    (ih : Right limit perClient m slots) {c : Client} (hc : c ∈ slots) :
    Right limit perClient (release m c) (slots.erase c) := by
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

theorem Right.perm {limit perClient : Nat} {m : Counts Client} {a b : List Client}
    (h : Right limit perClient m a) (p : a.Perm b) : Right limit perClient m b :=
  ⟨fun c => p.count_eq c ▸ h.each c, p.length_eq ▸ h.all, h.keys, h.positive,
    p.length_eq ▸ h.within, fun c => p.count_eq c ▸ h.fair c⟩

theorem map_erase_perm {α β : Type} [DecidableEq α] [DecidableEq β] (f : α → β) {l : List α} {x : α}
    (h : x ∈ l) : ((l.map f).erase (f x)).Perm ((l.erase x).map f) := by
  have := ((List.perm_cons_erase h).map f).erase (f x)
  simpa using this

/-! ## With projects -/

variable {Project : Type} [DecidableEq Project]

structure Limits where
  total : Nat
  perProject : Nat
  perClient : Nat

/-- `Open`. -/
structure Open (Client Project : Type) where
  clients : Counts Client
  projects : Counts Project

/-- `Limiter::acquire`. -/
def acquire (l : Limits) (o : Open Client Project) (c : Client) (p : Project) :
    Option (Open Client Project) :=
  if get o.clients c ≥ l.perClient ∨ get o.projects p ≥ l.perProject ∨ total o.projects ≥ l.total
  then none
  else some ⟨set o.clients c (get o.clients c + 1), set o.projects p (get o.projects p + 1)⟩

/-- `Slot::drop`. -/
def drop (o : Open Client Project) (c : Client) (p : Project) : Open Client Project :=
  ⟨release o.clients c, release o.projects p⟩

/-- What can come about: slots are acquired, and those that are open dropped.
Nothing is assumed of whose a client is: addresses are used again, by other
projects. -/
inductive Reachable (l : Limits) : Open Client Project → List (Client × Project) → Prop
  | start : Reachable l ⟨[], []⟩ []
  | acquire {o o' slots c p} : Reachable l o slots →
      acquire l o c p = some o' → Reachable l o' ((c, p) :: slots)
  | drop {o slots c p} : Reachable l o slots → (c, p) ∈ slots →
      Reachable l (drop o c p) (slots.erase (c, p))

theorem reachable_right {l : Limits} {o : Open Client Project} {slots : List (Client × Project)}
    (h : Reachable l o slots) :
    Right l.total l.perClient o.clients (slots.map (·.1)) ∧
      Right l.total l.perProject o.projects (slots.map (·.2)) := by
  induction h with
  | start => exact ⟨right_start, right_start⟩
  | @acquire o o' slots c p _ hacq ih =>
    unfold acquire at hacq
    split at hacq
    · simp at hacq
    · rename_i hfree
      simp only [not_or, Nat.not_le, ge_iff_le] at hfree
      simp only [Option.some.injEq] at hacq
      subst hacq
      have h1 := ih.1.all
      have h2 := ih.2.all
      simp only [List.length_map] at h1 h2
      exact ⟨right_acquire ih.1 c hfree.1 (by omega), right_acquire ih.2 p hfree.2.1 hfree.2.2⟩
  | @drop o slots c p _ hc ih =>
    exact ⟨(right_release ih.1 (List.mem_map_of_mem hc)).perm (map_erase_perm Prod.fst hc),
      (right_release ih.2 (List.mem_map_of_mem hc)).perm (map_erase_perm Prod.snd hc)⟩

section
variable {l : Limits} {o : Open Client Project} {slots : List (Client × Project)}
  (h : Reachable l o slots)
include h

/-- **Never more open than the limits say**, of all, of one project, or of one
client. -/
theorem limits_hold : slots.length ≤ l.total ∧
    (∀ p, (slots.map (·.2)).count p ≤ l.perProject) ∧
    ∀ c, (slots.map (·.1)).count c ≤ l.perClient :=
  ⟨by simpa using (reachable_right h).2.within, (reachable_right h).2.fair,
    (reachable_right h).1.fair⟩

/-- **A client is refused only at one of the limits**, so while others are at
theirs it still gets its own. -/
theorem refused_iff (c : Client) (p : Project) :
    acquire l o c p = none ↔ l.perClient ≤ (slots.map (·.1)).count c ∨
      l.perProject ≤ (slots.map (·.2)).count p ∨ l.total ≤ slots.length := by
  have ⟨h1, h2⟩ := reachable_right h
  have h3 := h2.all
  rw [List.length_map] at h3
  simp only [acquire, h1.each, h2.each, h3, ge_iff_le, ite_eq_left_iff, reduceCtorEq, imp_false,
    Classical.not_not]

/-- **One project alone never keeps others out**, as long as it may not have all
there is: a client of a project with nothing open gets its slot. -/
theorem others_get_in {c : Client} {p q : Project} (hc : 0 < l.perClient) (hp : 0 < l.perProject)
    (ht : l.perProject < l.total) (only : ∀ s ∈ slots, s.2 = q) (hpq : p ≠ q)
    (fresh : ∀ s ∈ slots, s.1 ≠ c) : acquire l o c p ≠ none := by
  have hq := (limits_hold h).2.1 q
  have all : (slots.map (·.2)).count q = slots.length := by
    rw [List.count_eq_length.mpr, List.length_map]
    simpa using fun b a hs => (only (a, b) hs).symm
  have none_p : (slots.map (·.2)).count p = 0 := by
    rw [List.count_eq_zero]
    simp only [List.mem_map, not_exists, not_and]
    exact fun s hs he => hpq (he ▸ only s hs)
  have none_c : (slots.map (·.1)).count c = 0 := by
    rw [List.count_eq_zero]
    simp only [List.mem_map, not_exists, not_and]
    exact fun s hs he => fresh s hs he
  rw [ne_eq, refused_iff h, none_p, none_c]
  omega

/-- **Dropping a slot never counts below zero** (`*n -= 1` doesn't overflow). -/
theorem no_underflow {c : Client} {p : Project} (hc : (c, p) ∈ slots) :
    0 < get o.clients c ∧ 0 < get o.projects p := by
  rw [(reachable_right h).1.each, (reachable_right h).2.each]
  exact ⟨List.count_pos_iff.mpr (List.mem_map_of_mem hc),
    List.count_pos_iff.mpr (List.mem_map_of_mem hc)⟩

omit h in
theorem Right.empty {limit perClient : Nat} {m : Counts Client} (r : Right limit perClient m []) :
    m = [] := by
  cases m with
  | nil => rfl
  | cons e m =>
    have h1 := r.positive e (by simp)
    have h2 := r.all
    simp [total] at h2
    omega

/-- **Nothing leaks**: with all slots dropped the maps are empty. -/
theorem no_leak (hs : slots = []) : o.clients = [] ∧ o.projects = [] := by
  subst hs
  exact ⟨(reachable_right h).1.empty, (reachable_right h).2.empty⟩

end

end Ownlab.Limiter
