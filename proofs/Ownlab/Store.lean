import Ownlab.Small

/-!
# The store

`ownlab-daemon/src/store.rs`: one table of text keys, `kind/project/name`, in which all
projects are. Each change of it is one transaction. What else is proven about projects
takes it that what was saved is what is loaded.
-/

namespace Ownlab.Store

abbrev Text := List Char

structure Record where
  data : Nat
  /-- It belongs to a database. -/
  database : Bool
  deriving DecidableEq, Repr

abbrev Table := Text → Option Record

/-- What a project has, by kind and name. Its policy is one of the kind `policy`, which
isn't there if it is empty. -/
abbrev Project := List ((Text × Text) × Record)

def Project.get (p : Project) (k : Text × Text) : Option Record :=
  (p.find? (·.1 == k)).map (·.2)

def key (kind project name : Text) : Text := kind ++ '/' :: (project ++ '/' :: name)

def workload : Text := "workload".toList
def run : Text := "run".toList

/-- What the keys of a workload's runs start with. -/
def runs (project name : Text) : Text := key run project (name ++ ['/'])
def runKey (project name id : Text) : Text := key run project (name ++ '/' :: id)

/-! ## What changes it -/

def remove (t : Table) (k : Text) : Table := fun x => if x = k then none else t x
def insert (t : Table) (k : Text) (r : Record) : Table := fun x => if x = k then some r else t x
def removeAll (t : Table) (pre : Text) : Table := fun x => if pre.isPrefixOf x then none else t x

/-- `deleted_workloads`: a database's is another one than one of the same name that isn't. -/
def deleted (old new : Project) : List Text :=
  (old.filter fun e => e.1.1 == workload && !(new.get e.1).any (·.database == e.2.database)).map
    (·.1.2)

/-- `save_project`. -/
def save (t : Table) (p : Text) (old new : Project) : Table :=
  let t := (old.filter fun e => (new.get e.1).isNone).foldl
    (fun t e => remove t (key e.1.1 p e.1.2)) t
  let t := (new.filter fun e => old.get e.1 != some e.2).foldl
    (fun t e => insert t (key e.1.1 p e.1.2) e.2) t
  (deleted old new).foldl (fun t w => removeAll t (runs p w)) t

/-- `add_run`. -/
def addRun (t : Table) (p w id : Text) (r : Record) : Table :=
  if (t (key workload p w)).isSome then insert t (runKey p w id) r else t

/-- `update_run`. -/
def updateRun (t : Table) (p w id : Text) (r : Record) : Table :=
  if (t (runKey p w id)).isSome then insert t (runKey p w id) r else t

/-- `mark_completed` and `resumed`: a workload's record is changed if it is there. -/
def updateWorkload (t : Table) (p w : Text) (f : Record → Record) : Table :=
  match t (key workload p w) with
  | some r => insert t (key workload p w) (f r)
  | none => t

/-! ## Reading it -/

/-- `scan`: from the first key that isn't before `pre`, until one doesn't start with it. -/
def scan (pre : Text) (keys : List Text) : List Text :=
  (keys.dropWhile (· < pre)).takeWhile (pre.isPrefixOf ·)

/-- `remove_all`: the range of keys it removes. -/
def range (pre : Text) (keys : List Text) : List Text :=
  keys.filter fun k => !(k < pre) && k < pre ++ [Char.ofNat 0x7f]

/-! ## Keys -/

def Plain (s : Text) : Prop := '/' ∉ s

theorem key_inj {k p n k' p' n' : Text} (hk : Plain k) (hk' : Plain k') (hp : Plain p)
    (hp' : Plain p') (h : key k p n = key k' p' n') : k = k' ∧ p = p' ∧ n = n' := by
  obtain ⟨h1, h2⟩ := split_unique hk hk' h
  exact ⟨h1, split_unique hp hp' h2⟩

theorem run_plain : Plain run := by unfold Plain run; decide
theorem workload_plain : Plain workload := by unfold Plain workload; decide

theorem runs_prefix {k p n q w : Text} (hk : Plain k) (hp : Plain p) (hq : Plain q)
    (h : (runs q w).isPrefixOf (key k p n) = true) :
    k = run ∧ p = q ∧ (w ++ ['/']) <+: n := by
  obtain ⟨s, hs⟩ := List.isPrefixOf_iff_prefix.mp h
  have : key run q (w ++ ['/'] ++ s) = key k p n := by rw [← hs]; simp [runs, key]
  obtain ⟨h1, h2, h3⟩ := key_inj run_plain hk hq hp this
  exact ⟨h1.symm, h2.symm, s, h3⟩

/-! ## Saving -/

/-- What a project can have: no name has a `/`, nothing is there twice, and runs aren't
part of it. -/
structure Good (p : Project) : Prop where
  kinds : ∀ e ∈ p, Plain e.1.1 ∧ e.1.1 ≠ run
  once : (p.map (·.1)).Nodup

/-- `load_project` gives `p`. -/
def Loads (t : Table) (project : Text) (p : Project) : Prop :=
  ∀ k n, Plain k → k ≠ run → t (key k project n) = p.get (k, n)

theorem get_some {p : Project} (h : (p.map (·.1)).Nodup) {k : Text × Text} {r : Record} :
    p.get k = some r ↔ (k, r) ∈ p := by
  induction p with
  | nil => simp [Project.get]
  | cons e p ih =>
    simp only [List.map_cons, List.nodup_cons] at h
    have ih := ih h.2
    unfold Project.get at ih ⊢
    simp only [List.find?_cons, List.mem_cons]
    by_cases he : e.1 = k
    · subst he
      simp only [beq_self_eq_true, Option.map_some, Option.some.injEq]
      constructor
      · rintro rfl; exact .inl rfl
      · rintro (h1 | h1)
        · rw [← h1]
        · exact absurd (List.mem_map.mpr ⟨_, h1, rfl⟩) h.1
    · have : (e.1 == k) = false := by simpa using he
      simp only [this, ih]
      constructor
      · exact .inr
      · rintro (h1 | h1)
        · exact absurd (by rw [← h1]) he
        · exact h1

theorem removed_at (p : Text) (l : Project) (t : Table) (x : Text) :
    (l.foldl (fun t e => remove t (key e.1.1 p e.1.2)) t) x =
      if ∃ e ∈ l, key e.1.1 p e.1.2 = x then none else t x := by
  induction l generalizing t with
  | nil => simp
  | cons e l ih =>
    rw [List.foldl_cons, ih]
    by_cases h : ∃ e ∈ l, key e.1.1 p e.1.2 = x
    · have : ∃ e' ∈ e :: l, key e'.1.1 p e'.1.2 = x := by
        obtain ⟨a, ha, hx⟩ := h; exact ⟨a, by simp [ha], hx⟩
      rw [ite_eq_left h, ite_eq_left this]
    · rw [ite_eq_right h]
      by_cases hx : key e.1.1 p e.1.2 = x
      · rw [ite_eq_left ⟨e, by simp, hx⟩, remove, ite_eq_left hx.symm]
      · rw [remove, ite_eq_right (Ne.symm hx), ite_eq_right]
        rintro ⟨a, ha, h1⟩
        rcases List.mem_cons.mp ha with rfl | ha
        · exact hx h1
        · exact h ⟨a, ha, h1⟩

theorem inserted_other (p : Text) (l : Project) (t : Table) (x : Text)
    (h : ∀ e ∈ l, key e.1.1 p e.1.2 ≠ x) :
    (l.foldl (fun t e => insert t (key e.1.1 p e.1.2) e.2) t) x = t x := by
  induction l generalizing t with
  | nil => rfl
  | cons e l ih =>
    rw [List.foldl_cons, ih _ fun a ha => h a (by simp [ha]), insert,
      ite_eq_right (Ne.symm (h e (by simp)))]

theorem inserted_at {p : Text} (hp : Plain p) {l : Project} (hl : (l.map (·.1)).Nodup)
    (hk : ∀ e ∈ l, Plain e.1.1) (t : Table) {e : (Text × Text) × Record} (he : e ∈ l) :
    (l.foldl (fun t e => insert t (key e.1.1 p e.1.2) e.2) t) (key e.1.1 p e.1.2) = some e.2 := by
  induction l generalizing t with
  | nil => simp at he
  | cons a l ih =>
    simp only [List.map_cons, List.nodup_cons] at hl
    rw [List.foldl_cons]
    rcases List.mem_cons.mp he with rfl | he
    · rw [inserted_other, insert, ite_eq_left rfl]
      intro b hb hx
      obtain ⟨h1, -, h2⟩ := key_inj (hk b (by simp [hb])) (hk e (by simp)) hp hp hx
      exact hl.1 (List.mem_map.mpr ⟨b, hb, Prod.ext h1 h2⟩)
    · exact ih hl.2 (fun b hb => hk b (by simp [hb])) _ he

theorem cleared_at (p : Text) (l : List Text) (t : Table) (x : Text) :
    (l.foldl (fun t w => removeAll t (runs p w)) t) x =
      if ∃ w ∈ l, (runs p w).isPrefixOf x = true then none else t x := by
  induction l generalizing t with
  | nil => simp
  | cons w l ih =>
    rw [List.foldl_cons, ih]
    by_cases h : ∃ w ∈ l, (runs p w).isPrefixOf x = true
    · have : ∃ w' ∈ w :: l, (runs p w').isPrefixOf x = true := by
        obtain ⟨a, ha, hx⟩ := h; exact ⟨a, by simp [ha], hx⟩
      rw [ite_eq_left h, ite_eq_left this]
    · rw [ite_eq_right h]
      by_cases hx : (runs p w).isPrefixOf x = true
      · rw [ite_eq_left ⟨w, by simp, hx⟩, removeAll, ite_eq_left hx]
      · rw [removeAll, ite_eq_right hx, ite_eq_right]
        rintro ⟨a, ha, h1⟩
        rcases List.mem_cons.mp ha with rfl | ha
        · exact hx h1
        · exact h ⟨a, ha, h1⟩

/-- Saving a project changes only its own keys, not passkeys or tokens, which have no
second `/`. -/
theorem save_elsewhere (t : Table) {p : Text} {old new : Project} {x : Text}
    (hx : ∀ k n, x ≠ key k p n) : save t p old new x = t x := by
  unfold save
  rw [cleared_at, ite_eq_right, inserted_other _ _ _ _ fun e _ h => hx _ _ h.symm, removed_at, ite_eq_right]
  · rintro ⟨e, _, h⟩; exact hx _ _ h.symm
  · rintro ⟨w, _, h⟩
    obtain ⟨s, hs⟩ := List.isPrefixOf_iff_prefix.mp h
    exact hx run (w ++ ['/'] ++ s) (by rw [← hs]; simp [runs, key])

/-- **What was saved is what is loaded.** -/
theorem load_save {t : Table} {p : Text} {old new : Project} (hp : Plain p) (ho : Good old)
    (hn : Good new) (h : Loads t p old) : Loads (save t p old new) p new := by
  intro k n hk hr
  unfold save
  have hc : ¬∃ w ∈ deleted old new, (runs p w).isPrefixOf (key k p n) = true := by
    rintro ⟨w, _, hw⟩; exact hr (runs_prefix hk hp hp hw).1
  rw [cleared_at, ite_eq_right hc]
  cases hg : new.get (k, n) with
  | some r =>
    have hm := (get_some hn.once).mp hg
    by_cases hs : old.get (k, n) = some r
    · rw [inserted_other, removed_at, ite_eq_right, h k n hk hr, hs]
      · rintro ⟨e, he, hx⟩
        rw [List.mem_filter] at he
        obtain ⟨h1, -, h2⟩ := key_inj (ho.kinds e he.1).1 hk hp hp hx
        rw [show e.1 = (k, n) from Prod.ext h1 h2, hg] at he
        simp at he
      · intro e he hx
        rw [List.mem_filter] at he
        obtain ⟨h1, -, h2⟩ := key_inj (hn.kinds e he.1).1 hk hp hp hx
        have h3 : e.1 = (k, n) := Prod.ext h1 h2
        have h4 : new.get (k, n) = some e.2 := (get_some hn.once).mpr (h3 ▸ he.1)
        rw [h3, hs, ← h4, hg] at he
        simp at he
    · exact inserted_at hp ((List.filter_sublist.map _).nodup hn.once)
        (fun e he => (hn.kinds e (List.mem_filter.mp he).1).1) _
        (e := ((k, n), r)) (List.mem_filter.mpr ⟨hm, by simpa using hs⟩)
  | none =>
    rw [inserted_other, removed_at]
    · split
      · rfl
      · rename_i hne
        rw [h k n hk hr]
        cases hgo : old.get (k, n) with
        | none => rfl
        | some r =>
          exact absurd ⟨((k, n), r), List.mem_filter.mpr
            ⟨(get_some ho.once).mp hgo, by simp [hg]⟩, rfl⟩ hne
    · intro e he hx
      rw [List.mem_filter] at he
      obtain ⟨h1, -, h2⟩ := key_inj (hn.kinds e he.1).1 hk hp hp hx
      have h3 : e.1 = (k, n) := Prod.ext h1 h2
      have : new.get (k, n) = some e.2 := (get_some hn.once).mpr (h3 ▸ he.1)
      rw [hg] at this
      simp at this

/-- **Nothing of another project changes**, its backups and runs included. -/
theorem others_kept (t : Table) {p q : Text} {old new : Project} (hp : Plain p) (hq : Plain q)
    (hne : q ≠ p) (ho : Good old) (hn : Good new) {k : Text} (hk : Plain k) (n : Text) :
    save t p old new (key k q n) = t (key k q n) := by
  unfold save
  rw [cleared_at, ite_eq_right, inserted_other, removed_at, ite_eq_right]
  · rintro ⟨e, he, h⟩
    exact hne (key_inj (ho.kinds e (List.mem_filter.mp he).1).1 hk hp hq h).2.1.symm
  · intro e he h
    exact hne (key_inj (hn.kinds e (List.mem_filter.mp he).1).1 hk hp hq h).2.1.symm
  · rintro ⟨w, _, h⟩; exact hne (runs_prefix hk hq hp h).2.1

/-! ## Runs -/

/-- Every run is of a workload that is there. -/
def Owned (t : Table) : Prop :=
  ∀ p w id, Plain p → Plain w → (t (runKey p w id)).isSome → (t (key workload p w)).isSome

theorem workload_not_run {p w q v id : Text} (hp : Plain p) (hq : Plain q) :
    key workload p w ≠ runKey q v id := fun h =>
  absurd (key_inj workload_plain run_plain hp hq h).1 (by decide)

/-- **A job's runs go with it, at once**: a new one of the same name has none. -/
theorem save_owned {t : Table} {p : Text} {old new : Project} (hp : Plain p) (ho : Good old)
    (hn : Good new) (h : Loads t p old) (hw : Owned t) : Owned (save t p old new) := by
  intro q w id hq hwp hr
  by_cases hqp : q = p
  · subst hqp
    rw [load_save hq ho hn h workload w workload_plain (by decide)]
    unfold save at hr
    rw [cleared_at] at hr
    split at hr
    · simp at hr
    · rename_i hne
      rw [inserted_other, removed_at, ite_eq_right] at hr
      · have h1 := hw q w id hq hwp hr
        rw [h workload w workload_plain (by decide)] at h1
        obtain ⟨r, hr1⟩ := Option.isSome_iff_exists.mp h1
        cases hg : new.get (workload, w) with
        | some _ => rfl
        | none =>
          refine absurd ⟨w, List.mem_map.mpr ⟨((workload, w), r), List.mem_filter.mpr
            ⟨(get_some ho.once).mp hr1, by simp [hg]⟩, rfl⟩, ?_⟩ hne
          exact List.isPrefixOf_iff_prefix.mpr ⟨id, by simp [runs, runKey, key]⟩
      · rintro ⟨e, he, hx⟩
        exact (ho.kinds e (List.mem_filter.mp he).1).2
          (key_inj (ho.kinds e (List.mem_filter.mp he).1).1 run_plain hq hq hx).1
      · intro e he hx
        exact (hn.kinds e (List.mem_filter.mp he).1).2
          (key_inj (hn.kinds e (List.mem_filter.mp he).1).1 run_plain hq hq hx).1
  · rw [runKey, others_kept t hp hq hqp ho hn run_plain] at hr
    rw [others_kept t hp hq hqp ho hn workload_plain]
    exact hw q w id hq hwp hr

/-- One that is replaced by a database's, or the other way round, takes its runs with it,
too. -/
theorem replaced_forgotten (t : Table) {p w id : Text} {old new : Project} {a b : Record}
    (ha : ((workload, w), a) ∈ old) (hb : new.get (workload, w) = some b)
    (hd : a.database ≠ b.database) : save t p old new (runKey p w id) = none := by
  unfold save
  rw [cleared_at, ite_eq_left]
  refine ⟨w, List.mem_map.mpr ⟨_, List.mem_filter.mpr ⟨ha, ?_⟩, rfl⟩,
    List.isPrefixOf_iff_prefix.mpr ⟨id, by simp [runs, runKey, key]⟩⟩
  simpa [hb] using Ne.symm hd

theorem insert_owned {t : Table} {k : Text} {r : Record} (hw : Owned t)
    (h : ∀ p w id, Plain p → Plain w → k = runKey p w id → (t (key workload p w)).isSome) :
    Owned (insert t k r) := by
  intro p w id hp hwp hr
  unfold insert at hr ⊢
  split
  · rfl
  · split at hr
    · rename_i hk; exact h p w id hp hwp hk.symm
    · exact hw p w id hp hwp hr

theorem runKey_inj {p w id p' w' id' : Text} (hp : Plain p) (hp' : Plain p') (hw : Plain w)
    (hw' : Plain w') (h : runKey p w id = runKey p' w' id') : p = p' ∧ w = w' := by
  obtain ⟨-, h1, h2⟩ := key_inj run_plain run_plain hp hp' h
  exact ⟨h1, (split_unique hw hw' h2).1⟩

theorem addRun_owned {t : Table} {p w id : Text} {r : Record} (hp : Plain p) (hwp : Plain w)
    (hw : Owned t) : Owned (addRun t p w id r) := by
  unfold addRun
  split
  · refine insert_owned hw fun q v i hq hv h => ?_
    obtain ⟨rfl, rfl⟩ := runKey_inj hp hq hwp hv h
    assumption
  · exact hw

/-- **A run that ends once its job is gone isn't written down.** -/
theorem updateRun_owned {t : Table} {p w id : Text} {r : Record} (hp : Plain p) (hwp : Plain w)
    (hw : Owned t) : Owned (updateRun t p w id r) := by
  unfold updateRun
  split
  · refine insert_owned hw fun q v i hq hv h => ?_
    obtain ⟨rfl, rfl⟩ := runKey_inj hp hq hwp hv h
    exact hw _ _ _ hp hwp ‹_›
  · exact hw

theorem updateWorkload_owned {t : Table} {p w : Text} {f : Record → Record} (hp : Plain p)
    (hw : Owned t) : Owned (updateWorkload t p w f) := by
  unfold updateWorkload
  split
  · exact insert_owned hw fun q v i hq hv h => absurd h (workload_not_run hp hq)
  · exact hw

/-- **A project that was emptied and has no backups is gone from the store.** -/
theorem emptied {t : Table} {p : Text} {old : Project} (hp : Plain p) (ho : Good old)
    (h : Loads t p old) (hw : Owned t) (k n : Text) (hk : Plain k)
    (hrun : k = run → ∃ w id, Plain w ∧ n = w ++ '/' :: id) : save t p old [] (key k p n) = none := by
  have hg : Good [] := ⟨by simp, by simp⟩
  by_cases hr : k = run
  · obtain ⟨w, id, hwp, rfl⟩ := hrun hr
    subst hr
    cases hs : save t p old [] (key run p (w ++ '/' :: id)) with
    | none => rfl
    | some r =>
      have := save_owned hp ho hg h hw p w id hp hwp (by rw [runKey, hs]; rfl)
      rw [load_save hp ho hg h workload w workload_plain (by decide)] at this
      simp [Project.get] at this
  · rw [load_save hp ho hg h k n hk hr]; simp [Project.get]

/-! ## Scanning -/

theorem prefix_not_lt {pre k : Text} (h : pre <+: k) : ¬k < pre := by
  induction pre generalizing k with
  | nil => simp
  | cons a pre ih =>
    obtain ⟨s, rfl⟩ := h
    rw [List.cons_append, List.cons_lt_cons_iff]
    rintro (h | ⟨-, h⟩)
    · exact absurd h (Char.lt_irrefl a)
    · exact ih ⟨s, rfl⟩ h

/-- What is between a prefix and a key with it has it, too. -/
theorem prefix_between {pre x y : Text} (h1 : ¬x < pre) (h2 : x < y) (h : pre <+: y) :
    pre <+: x := by
  induction pre generalizing x y with
  | nil => simp
  | cons a pre ih =>
    obtain ⟨s, rfl⟩ := h
    cases x with
    | nil => simp at h1
    | cons b x =>
      rw [List.cons_lt_cons_iff, not_or] at h1
      rw [List.cons_append, List.cons_lt_cons_iff] at h2
      rcases h2 with h2 | ⟨rfl, h2⟩
      · exact absurd h2 h1.1
      · have := ih (fun h => h1.2 ⟨rfl, h⟩) h2 ⟨s, rfl⟩
        exact List.cons_prefix_cons.mpr ⟨rfl, this⟩

/-- **A scan finds all keys with the prefix, and no others**, though it stops at the first
without it. -/
theorem scan_spec (pre : Text) (keys : List Text) (h : keys.Pairwise (· < ·)) :
    scan pre keys = keys.filter (pre.isPrefixOf ·) := by
  induction keys with
  | nil => rfl
  | cons x keys ih =>
    rw [List.pairwise_cons] at h
    by_cases hx : x < pre
    · have : pre.isPrefixOf x = false := by
        cases hp : pre.isPrefixOf x with
        | false => rfl
        | true => exact absurd hx (prefix_not_lt (List.isPrefixOf_iff_prefix.mp hp))
      simp only [scan, List.dropWhile_cons, hx, decide_true, ite_eq_left, List.filter_cons, this]
      exact ih h.2
    · have hd : (x :: keys).dropWhile (· < pre) = x :: keys := by simp [hx]
      rw [scan, hd]
      clear ih hd
      induction keys generalizing x with
      | nil => cases hp : pre.isPrefixOf x <;> simp [hp]
      | cons y keys ih =>
        have hxy := h.1 y (by simp)
        by_cases hp : pre.isPrefixOf x = true
        · have hy : ¬y < pre := fun hy =>
            prefix_not_lt (List.isPrefixOf_iff_prefix.mp hp) (List.lt_trans hxy hy)
          rw [List.takeWhile_cons_of_pos hp, List.filter_cons_of_pos hp,
            ih y (List.pairwise_cons.mp h.2) hy]
        · rw [List.takeWhile_cons_of_neg hp, List.filter_cons_of_neg hp, eq_comm,
            List.filter_eq_nil_iff]
          exact fun z hz hpz => hp (List.isPrefixOf_iff_prefix.mpr
            (prefix_between hx (h.1 z hz) (List.isPrefixOf_iff_prefix.mp hpz)))

/-- **What is removed by a prefix is what has it**, as keys are ASCII. -/
theorem range_spec (pre : Text) (keys : List Text) (h : ∀ k ∈ keys, ∀ c ∈ k, c < Char.ofNat 0x7f) :
    range pre keys = keys.filter (pre.isPrefixOf ·) := by
  refine List.filter_congr fun k hm => ?_
  have hk := h k hm
  clear hm h
  rw [Bool.eq_iff_iff, List.isPrefixOf_iff_prefix]
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq, decide_eq_false_iff_not]
  constructor
  · rintro ⟨h1, h2⟩
    induction pre generalizing k with
    | nil => simp
    | cons a pre ih =>
      cases k with
      | nil => simp at h1
      | cons b k =>
        rw [List.cons_lt_cons_iff, not_or] at h1
        rw [List.cons_append, List.cons_lt_cons_iff] at h2
        rcases h2 with h2 | ⟨rfl, h2⟩
        · exact absurd h2 h1.1
        · exact List.cons_prefix_cons.mpr ⟨rfl, ih k (fun c hc => hk c (by simp [hc]))
            (fun h => h1.2 ⟨rfl, h⟩) h2⟩
  · intro hp
    refine ⟨prefix_not_lt hp, ?_⟩
    obtain ⟨s, rfl⟩ := hp
    induction pre with
    | nil =>
      cases s with
      | nil => simp
      | cons c s => exact List.cons_lt_cons_iff.mpr (.inl (hk c (by simp)))
    | cons a pre ih =>
      rw [List.cons_append, List.cons_append, List.cons_lt_cons_iff]
      exact .inr ⟨rfl, ih fun c hc => hk c (by simp at hc ⊢; exact .inr hc)⟩

end Ownlab.Store
