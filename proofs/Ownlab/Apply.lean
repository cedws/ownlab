/-!
# Applying a manifest

`plan` and `desired` in `ownlab-daemon/src/apply.rs`, with what
`databases::materialize`, `trash::take_removed`, and `deleted_workloads` do to their
result.

A database makes a workload and a volume of its name, and two secrets. Any other
workload, volume, or secret is made by hand, and may have the name of one that a
database had, or is about to have.
-/

namespace Ownlab.Apply

inductive Kind
  | workload | volume | secret
  deriving DecidableEq, Repr

abbrev Key := Kind × String

/-- A workload, volume, or secret. -/
structure Rec where
  /-- What it is to be; a secret's value. -/
  spec : Nat
  /-- A database made it: the one that `maker` says. -/
  made : Bool
  deriving DecidableEq, Repr

inductive Trashed
  | volume (name : String) (spec : Nat)
  | bucket (name : String) (spec : Nat)
  deriving DecidableEq, Repr

structure Project where
  owned : Key → Option Rec
  buckets : String → Option Nat
  databases : String → Option Nat
  trash : List Trashed
  /-- Snapshots, and whatever else manifests don't have. -/
  rest : List String

structure Manifest where
  /-- A secret may come without a value: then it is to have one already. -/
  owned : Key → Option (Option Nat)
  buckets : String → Option Nat
  databases : String → Option Nat
  prune : Bool

/-- The database that makes the workload, volume, or secret of a name, if there is
one of the right name. Volumes and workloads are called like it, secrets `<name>-url`
and `<name>-password`. -/
def maker : Key → Option String
  | (.secret, n) =>
    if n.endsWith "-url" then some (n.dropEnd 4).toString
    else if n.endsWith "-password" then some (n.dropEnd 9).toString
    else none
  | (_, n) => some n

/-- What there is afterwards of a kind that manifests have in full: buckets and
databases. -/
def merged (old new : Option α) (prune : Bool) : Option α :=
  match new with
  | some s => some s
  | none => if prune then none else old

def databases (old : Project) (m : Manifest) (n : String) : Option Nat :=
  merged (old.databases n) (m.databases n) m.prune

/-- What the database that makes this is to be, if there is to be one. -/
def making (old : Project) (m : Manifest) (k : Key) : Option Nat :=
  (maker k).bind (databases old m)

/-- What becomes of a name. `none` if the manifest is refused for it. -/
def after (old : Project) (m : Manifest) (k : Key) : Option (Option Rec) :=
  match making old m k, m.owned k, old.owned k with
  -- A secret that a database made may be named, as long as it isn't changed.
  | some _, some v, some r =>
    if k.1 = .secret ∧ r.made = true ∧ (v = none ∨ v = some r.spec) then some (some r) else none
  | some _, some _, none => none
  | some d, none, some r =>
    if r.made ∨ m.prune then some (some ⟨if k.1 = .secret ∧ r.made then r.spec else d, true⟩)
    else none
  | some d, none, none => some (some ⟨d, true⟩)
  | none, some (some v), _ => some (some ⟨v, false⟩)
  | none, some none, some r => if r.made then none else some (some r)
  | none, some none, none => none
  | none, none, some r => if r.made ∨ m.prune then some none else some (some r)
  | none, none, none => some none

/-- Whether what has a name now is what had it before, not another of that name:
instances and data are the same ones only then. -/
def continues (old new : Option Rec) : Bool :=
  match old, new with
  | some o, some n => o.made == n.made
  | _, _ => false

/-- What goes to the trash: volumes and buckets that aren't there any more. -/
def removed (old : Project) (owned : Key → Option Rec) (buckets : String → Option Nat)
    (names : List String) : List Trashed :=
  names.filterMap (fun n =>
    match old.owned (.volume, n) with
    | some r => if continues (some r) (owned (.volume, n)) then none else some (.volume n r.spec)
    | none => none) ++
  names.filterMap fun n =>
    match old.buckets n, buckets n with
    | some s, none => some (.bucket n s)
    | _, _ => none

/-- `desired`, of a project whose resources have these names. -/
def desired (old : Project) (m : Manifest) (names : List String) : Project :=
  let owned k := (after old m k).join
  let buckets n := merged (old.buckets n) (m.buckets n) m.prune
  { owned, buckets
    databases := databases old m
    trash := old.trash ++ removed old owned buckets names
    rest := old.rest }

/-- `apply` goes through: nothing is in the way of a database, and secrets have
values. -/
def Accepted (old : Project) (m : Manifest) : Prop := ∀ k, (after old m k).isSome

/-! ## The plan -/

inductive Action
  | create | update | delete
  deriving DecidableEq, Repr

/-- How `ownlab diff` names a difference. -/
def diff [DecidableEq α] (old new : Option α) : Option Action :=
  match old, new with
  | none, some _ => some .create
  | some o, some n => if o = n then none else some .update
  | some _, none => some .delete
  | none, none => none

/-- `diff_map`. -/
def planned [DecidableEq α] (old new : Option α) (prune : Bool) : Option Action :=
  match new, old with
  | some _, none => some .create
  | some n, some o => if o = n then none else some .update
  | none, some _ => if prune then some .delete else none
  | none, none => none

/-- What was made by hand, which is what plans are about. -/
def byHand (r : Option Rec) : Option Nat :=
  r.bind fun r => if r.made then none else some r.spec

/-- `kept_secret`, which plans go by for secrets; others only by those made by hand. -/
def kept (old : Project) (m : Manifest) (k : Key) : Option Nat :=
  (old.owned k).bind fun r =>
    if r.made then if k.1 = .secret ∧ (making old m k).isSome then some r.spec else none
    else some r.spec

def plan (old : Project) (m : Manifest) (k : Key) : Option Action :=
  match m.owned k with
  | some (some v) => planned (kept old m k) (some v) m.prune
  -- If it has no value, the manifest is refused.
  | some none => none
  | none => planned (byHand (old.owned k)) none m.prune

/-- What holds of a project that `materialize` has seen to: what databases make is
there if they are, and only then. -/
structure Good (p : Project) : Prop where
  made : ∀ k r, p.owned k = some r → r.made = true → ((maker k).bind p.databases).isSome
  there : ∀ k d, (maker k).bind p.databases = some d →
    ∃ r, p.owned k = some r ∧ r.made = true ∧ (k.1 ≠ .secret → r.spec = d)

/-- No volume or bucket is left out. -/
def Covers (names : List String) (p : Project) : Prop :=
  ∀ n, (p.owned (.volume, n)).isSome ∨ (p.buckets n).isSome → n ∈ names

/-! ## What is proven -/

variable {old : Project} {m : Manifest} {names : List String}

theorem desired_owned (k : Key) (h : (after old m k).isSome) :
    after old m k = some ((desired old m names).owned k) := by
  obtain ⟨r, h⟩ := Option.isSome_iff_exists.1 h
  simp [desired, h]

/-- **What manifests don't have stays**, `--prune` or not: snapshots, and what is in the
trash. -/
theorem rest_stays : (desired old m names).rest = old.rest ∧
    ∀ t ∈ old.trash, t ∈ (desired old m names).trash :=
  ⟨rfl, fun _ h => List.mem_append_left _ h⟩

/-- **No volume loses its data**: it is the same volume afterwards, or is in the
trash. -/
theorem volume_kept (hc : Covers names old) {n : String} {r : Rec}
    (h : old.owned (.volume, n) = some r) :
    continues (some r) ((desired old m names).owned (.volume, n)) = true ∨
      Trashed.volume n r.spec ∈ (desired old m names).trash := by
  cases hk : continues (some r) ((desired old m names).owned (.volume, n)) with
  | true => exact .inl rfl
  | false =>
    refine .inr (List.mem_append_right _ (List.mem_append_left _ (List.mem_filterMap.2 ?_)))
    refine ⟨n, hc n (.inl (by simp [h])), ?_⟩
    have hk' : continues (some r) (after old m (.volume, n)).join = false := hk
    simp [h, hk']

/-- Nor does a bucket. -/
theorem bucket_kept (hc : Covers names old) {n : String} {s : Nat} (h : old.buckets n = some s) :
    ((desired old m names).buckets n).isSome ∨
      Trashed.bucket n s ∈ (desired old m names).trash := by
  cases hk : merged (old.buckets n) (m.buckets n) m.prune with
  | some _ => exact .inl (by simp [desired, hk])
  | none =>
    refine .inr (List.mem_append_right _ (List.mem_append_right _ (List.mem_filterMap.2 ?_)))
    exact ⟨n, hc n (.inr (by simp [h])), by rw [h] at hk; simp [h, hk]⟩

/-- **Nothing is taken over.** What a database makes in place of something made by hand,
or the other way round, isn't the same: the volume before it is in the trash, and the
instances of the workload before it are disowned (`deleted_workloads`). -/
theorem not_taken_over (hc : Covers names old) {k : Key} {r r' : Rec}
    (h : old.owned k = some r) (h' : (desired old m names).owned k = some r')
    (hne : r.made ≠ r'.made) :
    continues (old.owned k) ((desired old m names).owned k) = false ∧
      (k.1 = .volume → Trashed.volume k.2 r.spec ∈ (desired old m names).trash) := by
  have hf : continues (some r) ((desired old m names).owned k) = false := by
    simp [h', continues, hne]
  refine ⟨h ▸ hf, fun hv => ?_⟩
  obtain ⟨kind, n⟩ := k
  obtain rfl : kind = .volume := hv
  exact (volume_kept hc h).resolve_left (by simp [hf])

/-- **The plan is what happens**: what it says of anything made by hand, and nothing
else, comes about. -/
theorem plan_exact {k : Key} (h : (after old m k).isSome) :
    plan old m k = diff (byHand (old.owned k)) (byHand ((desired old m names).owned k)) := by
  have hd : (desired old m names).owned k = (after old m k).join := rfl
  rw [hd]
  unfold plan kept
  unfold after at h ⊢
  rcases hw : m.owned k with _ | _ | v <;> rcases ho : old.owned k with _ | ⟨s, _ | _⟩ <;>
    rcases hk : making old m k with _ | d <;> cases hp : m.prune <;>
    simp_all [byHand, diff, planned]
  all_goals first
    | (split <;> simp_all [byHand, diff, planned])
    | skip

/-- What is in a plan for a bucket or a database is what happens to it, too. -/
theorem plan_exact' (old new : Option Nat) (prune : Bool) :
    planned old new prune = diff old (merged old new prune) := by
  cases old <;> cases new <;> cases prune <;> simp [planned, diff, merged]

/-- **What databases make is there if and only if they are.** -/
theorem desired_good (ha : Accepted old m) : Good (desired old m names) := by
  have hd (k) : (desired old m names).owned k = (after old m k).join := rfl
  have hb (k) : (maker k).bind (desired old m names).databases = making old m k := rfl
  constructor
  · intro k r hr hm
    rw [hb]
    rw [hd] at hr
    have h := ha k
    unfold after at h hr
    rcases hw : m.owned k with _ | _ | v <;> rcases ho : old.owned k with _ | ⟨s, _ | _⟩ <;>
      rcases hk : making old m k with _ | d <;> cases hp : m.prune <;> simp_all
    all_goals (subst hr; simp_all)
  · intro k d hk
    rw [hb] at hk
    rw [hd]
    have h := ha k
    unfold after at h ⊢
    rcases hw : m.owned k with _ | _ | v <;> rcases ho : old.owned k with _ | ⟨s, _ | _⟩ <;>
      cases hp : m.prune <;> simp_all

/-- **Applying the same manifest again does nothing.** -/
theorem again_nothing {k : Key} (h : (after old m k).isSome) :
    plan (desired old m names) m k = none := by
  have hd : (desired old m names).owned k = (after old m k).join := rfl
  have hb : making (desired old m names) m k = making old m k := by
    have : databases (desired old m names) m = databases old m := by
      funext n
      show merged (merged (old.databases n) (m.databases n) m.prune) _ _ = merged _ _ _
      cases old.databases n <;> cases m.databases n <;> cases m.prune <;> simp [merged]
    unfold making; rw [this]
  unfold plan kept
  rw [hd, hb]
  unfold after at h ⊢
  rcases hw : m.owned k with _ | _ | v <;> rcases ho : old.owned k with _ | ⟨s, _ | _⟩ <;>
    rcases hk : making old m k with _ | d <;> cases hp : m.prune <;>
    simp_all [byHand, planned]
  all_goals first
    | (split <;> simp_all [byHand, planned])
    | skip

/-- **If nothing is planned, there is nothing to do**, so `apply` may leave it at
that. -/
theorem empty_plan (hg : Good old) (hd : databases old m = old.databases) {k : Key}
    (ha : (after old m k).isSome) (h : plan old m k = none) :
    (desired old m names).owned k = old.owned k := by
  have hj : (desired old m names).owned k = (after old m k).join := rfl
  have hb : (maker k).bind old.databases = making old m k := by rw [← hd]; rfl
  have hm := hg.made k
  have ht := hg.there k
  rw [hb] at hm ht
  rw [hj]
  unfold plan kept at h
  unfold after at ha ⊢
  rcases hw : m.owned k with _ | _ | v <;> rcases ho : old.owned k with _ | ⟨s, _ | _⟩ <;>
    rcases hk : making old m k with _ | d <;> cases hp : m.prune <;>
    simp_all [byHand, planned]
  all_goals first
    | (split <;> simp_all)
    | skip

end Ownlab.Apply
