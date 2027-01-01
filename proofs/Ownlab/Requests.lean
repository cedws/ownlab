/-!
# What requests to the API change

`ownlab-daemon/src/api/resources.rs` and `workloads.rs`: creating, changing, and deleting one thing
at a time. `Apply` is about a whole manifest, and `Web` about who may ask.
-/

namespace Ownlab.Requests

inductive Kind
  | volume | bucket | secret | workload
  deriving DecidableEq, Inhabited

/-- What a workload refers to. -/
structure Spec where
  mounts : List String
  secrets : List String
  deriving DecidableEq

structure Thing where
  kind : Kind
  name : String
  /-- It belongs to the database, and is changed with that. -/
  database : Bool
  /-- Of a workload. -/
  spec : Spec
  deriving DecidableEq

def nothing : Spec := ⟨[], []⟩

/-- A rule of the policy: a workload may connect to another, or use a bucket. -/
structure Rule where
  src : String
  kind : Kind
  dst : String
  deriving DecidableEq

structure Project where
  things : List Thing
  policy : List Rule
  /-- Deleted volumes and buckets, with their data. -/
  trash : List (Kind × String)

def Project.get (p : Project) (k : Kind) (n : String) : Option Thing :=
  p.things.find? fun t => t.kind = k ∧ t.name = n

def Project.has (p : Project) (k : Kind) (n : String) : Bool := (p.get k n).isSome

def Rule.names (r : Rule) (k : Kind) (n : String) : Bool :=
  (k == .workload && r.src == n) || (r.kind == k && r.dst == n)

/-- What `Project::validate` asks for, of what these requests can change. -/
def Project.valid (p : Project) : Bool :=
  (p.things.all fun t => (t.spec.mounts.all (p.has .volume)) && t.spec.secrets.all (p.has .secret)) &&
    (p.policy.all fun r => p.has .workload r.src && p.has r.kind r.dst) &&
    -- Each volume has one writer (`Mounts`).
    decide (p.things.flatMap (·.spec.mounts)).Nodup

inductive Request
  | create (t : Thing)
  /-- Of a secret, also if there is none yet. -/
  | update (t : Thing)
  | delete (k : Kind) (n : String)
  | policy (rules : List Rule)

def Project.without (p : Project) (k : Kind) (n : String) : List Thing :=
  p.things.filter fun t => ¬(t.kind = k ∧ t.name = n)

/-- `refuse_if_used` and `refuse_if_in_policy`. -/
def Project.used (p : Project) (k : Kind) (n : String) : Bool :=
  (p.things.any fun t => (k == .volume && t.spec.mounts.contains n) ||
    (k == .secret && t.spec.secrets.contains n)) || p.policy.any (·.names k n)

def change (p : Project) : Request → Option Project
  | .create t => if p.has t.kind t.name then none else some { p with things := p.things ++ [t] }
  | .update t =>
    match p.get t.kind t.name with
    | none => if t.kind = .secret then some { p with things := p.things ++ [t] } else none
    | some old =>
      if old.database then none
      else some { p with things := p.things.map fun o =>
        if o.kind = t.kind ∧ o.name = t.name then t else o }
  | .delete k n =>
    match p.get k n with
    | none => none
    | some t =>
      if t.database || p.used k n then none
      else some { p with
        things := p.without k n
        trash := if k = .volume ∨ k = .bucket then (k, n) :: p.trash else p.trash }
  | .policy rules => some { p with policy := rules }

/-- A request is refused, or done as a whole: `Daemon::mutate`. -/
def handle (p : Project) (r : Request) : Option Project :=
  (change p r).bind fun q => if q.valid then some q else none

theorem handle_some {p q : Project} {r : Request} (h : handle p r = some q) :
    change p r = some q ∧ q.valid = true := by
  simp only [handle, Option.bind_eq_some_iff] at h
  obtain ⟨x, hx, h⟩ := h
  split at h
  · injection h with h; subst h; exact ⟨hx, by assumption⟩
  · cases h

/-- **No request leaves anything referred to that isn't there**: a workload has its volumes and
secrets, and the policy only names what there is. -/
theorem nothing_missing {p q : Project} {r : Request} (h : handle p r = some q) :
    (∀ t ∈ q.things, (∀ v ∈ t.spec.mounts, q.has .volume v) ∧ ∀ s ∈ t.spec.secrets, q.has .secret s) ∧
      ∀ r ∈ q.policy, q.has .workload r.src ∧ q.has r.kind r.dst := by
  have := (handle_some h).2
  simp only [Project.valid, Bool.and_eq_true, List.all_eq_true] at this
  exact ⟨this.1.1, this.1.2⟩

/-- What a request is about. -/
def Request.about : Request → Thing → Prop
  | .create t, x | .update t, x => x.kind = t.kind ∧ x.name = t.name
  | .delete k n, x => x.kind = k ∧ x.name = n
  | .policy _, _ => False

/-- **A request changes what it is about, and nothing else.** -/
theorem others_stay {p q : Project} {r : Request} (h : handle p r = some q) {t : Thing}
    (ht : ¬r.about t) : t ∈ q.things ↔ t ∈ p.things := by
  have h := (handle_some h).1
  cases r with
  | create x =>
    simp only [change] at h
    split at h
    · cases h
    · injection h with h; subst h
      have : t ≠ x := fun e => ht ⟨by rw [e], by rw [e]⟩
      simp [this]
  | update x =>
    have hx : t ≠ x := fun e => ht ⟨by rw [e], by rw [e]⟩
    simp only [change] at h
    split at h
    · split at h
      · injection h with h; subst h; simp [hx]
      · cases h
    · split at h
      · cases h
      · injection h with h; subst h
        simp only [List.mem_map]
        constructor
        · rintro ⟨o, ho, e⟩
          split at e
          · exact absurd e.symm hx
          · exact e ▸ ho
        · intro hm; exact ⟨t, hm, ite_eq_right ht⟩
  | delete k n =>
    simp only [change] at h
    split at h
    · cases h
    · split at h
      · cases h
      · injection h with h; subst h
        simp only [Project.without, List.mem_filter, decide_eq_true_eq]
        exact ⟨And.left, fun h => ⟨h, ht⟩⟩
  | policy l => injection h with h; subst h; rfl

/-- No two things of a kind have the same name. -/
def Project.Distinct (p : Project) : Prop :=
  ∀ a ∈ p.things, ∀ b ∈ p.things, a.kind = b.kind → a.name = b.name → a = b

theorem get_eq {p : Project} (hd : p.Distinct) {t : Thing} (h : t ∈ p.things) :
    p.get t.kind t.name = some t := by
  cases hg : p.get t.kind t.name with
  | none => exact absurd (List.find?_eq_none.1 hg t h) (by simp)
  | some x =>
    have hx := List.find?_some hg
    simp only [decide_eq_true_eq] at hx
    rw [hd x (List.mem_of_find?_eq_some hg) t h hx.1 hx.2]

/-- **What a database has made stays as it is**, whatever is asked for. -/
theorem database_stays {p q : Project} {r : Request} (hd : p.Distinct) (h : handle p r = some q)
    {t : Thing} (ht : t ∈ p.things) (hb : t.database = true) : t ∈ q.things := by
  by_cases ha : r.about t
  · have h := (handle_some h).1
    have hg := get_eq hd ht
    cases r with
    | create x =>
      simp only [change, Project.has, ← ha.1, ← ha.2, hg] at h; cases h
    | update x => simp only [change, ← ha.1, ← ha.2, hg, hb] at h; cases h
    | delete k n =>
      obtain ⟨rfl, rfl⟩ := ha
      simp only [change, hg, hb, Bool.true_or] at h; cases h
    | policy => exact ha.elim
  · exact (others_stay h ha).2 ht

/-- **Deleting a volume or a bucket doesn't delete its data**: what isn't there any more is in
the trash, and what was there stays. -/
theorem data_kept {p q : Project} {r : Request} (h : handle p r = some q) :
    (∀ t ∈ p.things, t.kind = .volume ∨ t.kind = .bucket →
      q.has t.kind t.name ∨ (t.kind, t.name) ∈ q.trash) ∧ ∀ x ∈ p.trash, x ∈ q.trash := by
  have hv := h
  have h := (handle_some h).1
  have here {t : Thing} (ht : t ∈ q.things) : q.has t.kind t.name = true := by
    cases hg : q.get t.kind t.name with
    | none => exact absurd (List.find?_eq_none.1 hg t ht) (by simp)
    | some => simp [Project.has, hg]
  refine ⟨fun t ht hk => ?_, fun x hx => ?_⟩
  · by_cases ha : r.about t
    · cases r with
      | create x =>
        simp only [change] at h
        split at h
        · cases h
        · injection h with h; subst h
          exact .inl (here (List.mem_append_left _ ht))
      | update x =>
        simp only [change] at h
        split at h
        · split at h
          · injection h with h; subst h; exact .inl (here (List.mem_append_left _ ht))
          · cases h
        · split at h
          · cases h
          · injection h with h; subst h
            refine .inl ?_
            rw [ha.1, ha.2]
            exact here (List.mem_map.2 ⟨t, ht, ite_eq_left ha⟩)
      | delete k n =>
        simp only [change] at h
        split at h
        · cases h
        · split at h
          · cases h
          · injection h with h; subst h
            obtain ⟨rfl, rfl⟩ := ha
            right; simp [hk]
      | policy => exact ha.elim
    · exact .inl (here ((others_stay hv ha).2 ht))
  · cases r with
    | create => simp only [change] at h; split at h <;> cases h; exact hx
    | update =>
      simp only [change] at h
      split at h <;> split at h <;> cases h <;> exact hx
    | delete k n =>
      simp only [change] at h
      split at h
      · cases h
      · split at h
        · cases h
        · injection h with h; subst h
          simp only
          split
          · exact List.mem_cons_of_mem _ hx
          · exact hx
    | policy => injection h with h; subst h; exact hx

end Ownlab.Requests
