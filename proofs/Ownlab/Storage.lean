/-!
# How objects are kept (`ownlab-s3/src/store.rs`)

A bucket is a directory with a file for each key's metadata, which names the file
with its data. Each change to it is a few steps that are atomic (renaming and
removing files), and the daemon can stop between any two. The index in memory is
what is read back from these files, so it isn't modelled.
-/

namespace Ownlab.Storage

abbrev Bytes := List UInt8
abbrev Key := String
/-- The name of a data file: one of its own for every write. -/
abbrev File := Nat

structure Meta where
  etag : String
  data : File
  deriving DecidableEq, Repr

structure Disk where
  metas : Key → Option Meta
  datas : File → Option Bytes

def Disk.empty : Disk := ⟨fun _ => none, fun _ => none⟩

def set [DecidableEq α] (f : α → Option β) (a : α) (b : Option β) : α → Option β :=
  fun x => if x = a then b else f x

/-- What the file system does at once. -/
inductive Step
  | putData (f : File) (b : Bytes)
  | putMeta (k : Key) (m : Meta)
  | removeMeta (k : Key)
  | removeData (f : File)

def Step.run (d : Disk) : Step → Disk
  | .putData f b => { d with datas := set d.datas f (some b) }
  | .putMeta k m => { d with metas := set d.metas k (some m) }
  | .removeMeta k => { d with metas := set d.metas k none }
  | .removeData f => { d with datas := set d.datas f none }

def run (d : Disk) (ss : List Step) : Disk := ss.foldl Step.run d

/-- What a client reads: the metadata and the data. -/
def Disk.get (d : Disk) (k : Key) : Option (Meta × Bytes) :=
  (d.metas k).bind fun m => (d.datas m.data).map (m, ·)

inductive Condition
  | none | absent | matches (etag : String)
  deriving DecidableEq, Repr

/-- `Precondition::holds`. -/
def Condition.holds : Condition → Option Meta → Bool
  | .none, _ => true
  | .absent, m => m.isNone
  | .matches e, m => m.any (·.etag == e)

/-- `Store::commit`: nothing, if the condition doesn't hold. -/
def commit (d : Disk) (k : Key) (m : Meta) (b : Bytes) (c : Condition) : Option (List Step) :=
  if c.holds (d.metas k) then
    some ([.putData m.data b, .putMeta k m] ++ ((d.metas k).map fun old => .removeData old.data).toList)
  else none

/-- `Store::delete`. -/
def delete (d : Disk) (k : Key) : List Step :=
  match d.metas k with
  | some m => [.removeMeta k, .removeData m.data]
  | none => []

/-! ## Uploads in parts -/

structure Upload where
  key : Key
  parts : Nat → Option Bytes

/-- The parts that a client names, by number, each with the ETag it gives for it if
any. One can't be named twice with another ETag. -/
def order (ps : List (Nat × Option String)) : Option (List (Nat × Option String)) :=
  let ps := ps.eraseDups.mergeSort fun a b => decide (a.1 ≤ b.1)
  if (ps.map (·.1)).Nodup ∧ ps ≠ [] then some ps else none

/-- `concat_parts`. -/
def concat (md5 : Bytes → String) (u : Upload) : List (Nat × Option String) → Option (List Bytes)
  | [] => some []
  | (n, etag) :: ps => (u.parts n).bind fun b =>
    if etag.all (· == md5 b) then (concat md5 u ps).map (b :: ·) else none

/-- What an upload is completed to: the data. -/
def complete (md5 : Bytes → String) (u : Upload) (ps : List (Nat × Option String)) : Option Bytes :=
  ((order ps).bind (concat md5 u)).map List.flatten

/-! ## Whatever happens -/

/-- Every object has its data, which no other has. -/
structure Whole (d : Disk) : Prop where
  data : ∀ k m, d.metas k = some m → (d.datas m.data).isSome
  own : ∀ k k' m m', d.metas k = some m → d.metas k' = some m' → m.data = m'.data → k = k'

theorem empty_whole : Whole Disk.empty := ⟨by simp [Disk.empty], by simp [Disk.empty]⟩

/-- With another object, or none, for a key. -/
def Disk.with (d : Disk) (k : Key) (o : Option (Meta × Bytes)) : Key → Option (Meta × Bytes) :=
  set d.get k o

theorem get_putData {d : Disk} (h : Whole d) {f : File} (hf : d.datas f = none) (b : Bytes) :
    ((Step.putData f b).run d).get = d.get ∧ Whole ((Step.putData f b).run d) := by
  have hne : ∀ k m, d.metas k = some m → m.data ≠ f := fun k m hm e => by
    have := h.data k m hm; rw [e, hf] at this; cases this
  refine ⟨funext fun k => ?_, fun k m hm => ?_, h.own⟩
  · simp only [Disk.get, Step.run]
    cases hm : d.metas k with
    | none => rfl
    | some m => simp [set, hne k m hm]
  · simp only [Step.run] at hm ⊢
    simp only [set, hne k m hm, ↓reduceIte]; exact h.data k m hm

/-- **A write that is cut short anywhere leaves the old object or the new one**, whole,
and every other object as it was. If it isn't cut short, it is the new one. -/
theorem commit_atomic {d : Disk} (h : Whole d) {k : Key} {m : Meta} {b : Bytes} {c : Condition}
    (hfresh : d.datas m.data = none) {ss : List Step} (hs : commit d k m b c = some ss) (n : Nat) :
    let d' := run d (ss.take n)
    Whole d' ∧ (d'.get = d.get ∨ d'.get = d.with k (some (m, b))) ∧
      (ss.length ≤ n → d'.get = d.with k (some (m, b))) := by
  unfold commit at hs
  split at hs
  case isFalse => simp at hs
  obtain rfl := Option.some.inj hs
  obtain ⟨g1, w1⟩ := get_putData h hfresh b
  have hne : ∀ k' m', d.metas k' = some m' → m'.data ≠ m.data := fun k' m' hm' e => by
    have := h.data k' m' hm'; rw [e, hfresh] at this; cases this
  -- Once the metadata is in place.
  let d2 := (Step.putMeta k m).run ((Step.putData m.data b).run d)
  have w2 : Whole d2 := by
    refine ⟨fun k' m' hm' => ?_, fun k1 k2 m1 m2 h1 h2 he => ?_⟩
    · simp only [d2, Step.run, set] at hm' ⊢
      split at hm'
      · obtain rfl := Option.some.inj hm'; simp
      · simp only [hne k' m' hm', ↓reduceIte]; exact h.data k' m' hm'
    · simp only [d2, Step.run, set] at h1 h2
      split at h1 <;> split at h2
      · simp_all
      · obtain rfl := Option.some.inj h1; exact absurd he.symm (hne k2 m2 h2)
      · obtain rfl := Option.some.inj h2; exact absurd he (hne k1 m1 h1)
      · exact h.own k1 k2 m1 m2 h1 h2 he
  have g2 : d2.get = d.with k (some (m, b)) := by
    funext k'
    simp only [d2, Disk.get, Disk.with, Step.run, set]
    split
    · simp
    · cases hm' : d.metas k' with
      | none => rfl
      | some m' => simp [hne k' m' hm']
  have step3 (old : Meta) (ho : d.metas k = some old) :
      Whole ((Step.removeData old.data).run d2) ∧ ((Step.removeData old.data).run d2).get = d2.get := by
    have hkeep : ∀ k' m', d2.metas k' = some m' → m'.data ≠ old.data := by
      intro k' m' hm' e
      simp only [d2, Step.run, set] at hm'
      split at hm'
      · obtain rfl := Option.some.inj hm'; exact hne k old ho e.symm
      · rename_i hk; exact hk (h.own k' k m' old hm' ho e)
    refine ⟨⟨fun k' m' hm' => ?_, w2.own⟩, funext fun k' => ?_⟩
    · have h1 := w2.data k' m' hm'
      show (set d2.datas old.data none m'.data).isSome
      simp only [set, hkeep k' m' hm', ↓reduceIte]; exact h1
    · simp only [Disk.get]
      show (d2.metas k').bind _ = _
      cases hm' : d2.metas k' with
      | none => rfl
      | some m' => simp [Step.run, set, hkeep k' m' hm']
  match n with
  | 0 => exact ⟨h, .inl rfl, by simp⟩
  | 1 => exact ⟨w1, .inl g1, by simp⟩
  | n + 2 =>
    cases ho : d.metas k with
    | none => simp only [Option.map_none, Option.toList_none, List.append_nil, List.take_succ_cons,
        List.take_nil]; exact ⟨w2, .inr g2, fun _ => g2⟩
    | some old =>
      obtain ⟨w3, g3⟩ := step3 old ho
      cases n with
      | zero => exact ⟨w2, .inr g2, fun _ => g2⟩
      | succ n =>
        simp only [Option.map_some, Option.toList_some, List.cons_append, List.nil_append,
          List.take_succ_cons, List.take_nil]
        exact ⟨w3, .inr (g3.trans g2), fun _ => g3.trans g2⟩

/-- **So is a deletion.** -/
theorem delete_atomic {d : Disk} (h : Whole d) (k : Key) (n : Nat) :
    let d' := run d ((delete d k).take n)
    Whole d' ∧ (d'.get = d.get ∨ d'.get = d.with k none) ∧
      ((delete d k).length ≤ n → d'.get = d.with k none) := by
  unfold delete
  cases ho : d.metas k with
  | none =>
    have : d.get = d.with k none := funext fun k' => by
      simp only [Disk.with, set]; split
      · rename_i e; simp [Disk.get, e, ho]
      · rfl
    simp only [List.take_nil]; exact ⟨h, .inl rfl, fun _ => this⟩
  | some m =>
    let d1 := (Step.removeMeta k).run d
    have w1 : Whole d1 := by
      refine ⟨fun k' m' hm' => ?_, fun k1 k2 m1 m2 h1 h2 he => ?_⟩
      · simp only [d1, Step.run, set] at hm'
        split at hm'
        · simp at hm'
        · exact h.data k' m' hm'
      · simp only [d1, Step.run, set] at h1 h2
        split at h1 <;> split at h2 <;> first | (simp at h1; done) | (simp at h2; done) | skip
        exact h.own k1 k2 m1 m2 h1 h2 he
    have g1 : d1.get = d.with k none := by
      funext k'; simp only [d1, Disk.get, Disk.with, Step.run, set]; split <;> rfl
    have hkeep : ∀ k' m', d1.metas k' = some m' → m'.data ≠ m.data := by
      intro k' m' hm' e
      simp only [d1, Step.run, set] at hm'
      split at hm'
      · simp at hm'
      · rename_i hk; exact hk (h.own k' k m' m hm' ho e)
    have w2 : Whole ((Step.removeData m.data).run d1) := by
      refine ⟨fun k' m' hm' => ?_, w1.own⟩
      have h1 := w1.data k' m' hm'
      show (set d1.datas m.data none m'.data).isSome
      simp only [set, hkeep k' m' hm', ↓reduceIte]; exact h1
    have g2 : ((Step.removeData m.data).run d1).get = d1.get := by
      funext k'
      simp only [Disk.get]
      show (d1.metas k').bind _ = _
      cases hm' : d1.metas k' with
      | none => rfl
      | some m' => simp [Step.run, set, hkeep k' m' hm']
    match n with
    | 0 => exact ⟨h, .inl rfl, by simp⟩
    | 1 => exact ⟨w1, .inr g1, fun _ => g1⟩
    | n + 2 =>
      simp only [List.take_succ_cons, List.take_nil]
      exact ⟨w2, .inr (g2.trans g1), fun _ => g2.trans g1⟩

/-- What a bucket can come to be: by writes and deletions, any of them cut short. -/
inductive Reachable : Disk → Prop
  | empty : Reachable Disk.empty
  | write {d k m b c ss} (n : Nat) : Reachable d → d.datas m.data = none →
      commit d k m b c = some ss → Reachable (run d (ss.take n))
  | delete {d} (k n) : Reachable d → Reachable (run d ((delete d k).take n))

/-- **No object is ever there without its data**, or with that of another. -/
theorem reachable_whole {d : Disk} (h : Reachable d) : Whole d := by
  induction h with
  | empty => exact empty_whole
  | write n _ hf hs ih => exact (commit_atomic ih hf hs n).1
  | delete k n _ ih => exact (delete_atomic ih k n).1

theorem get_meta {d : Disk} (h : Whole d) (k : Key) : (d.get k).map (·.1) = d.metas k := by
  unfold Disk.get
  cases hm : d.metas k with
  | none => rfl
  | some m =>
    obtain ⟨b, hb⟩ := Option.isSome_iff_exists.mp (h.data k m hm)
    simp [hb]

/-- **A conditional write happens only if what clients can read meets the condition**:
of two that both ask for no object to be there, only one does. -/
theorem condition_sound {d : Disk} (h : Whole d) {k : Key} {m : Meta} {b : Bytes} {c : Condition} :
    (commit d k m b c).isSome ↔ match c with
      | .none => True
      | .absent => d.get k = none
      | .matches e => ∃ m' b', d.get k = some (m', b') ∧ m'.etag = e := by
  have hg := get_meta h k
  unfold commit
  cases c with
  | none => simp [Condition.holds]
  | absent =>
    rw [← hg]
    cases d.get k <;> simp [Condition.holds]
  | «matches» e =>
    rw [← hg]
    cases d.get k with
    | none => simp [Condition.holds]
    | some o => obtain ⟨m', b'⟩ := o; simp [Condition.holds]

theorem concat_spec {md5 : Bytes → String} {u : Upload} {ps : List (Nat × Option String)}
    {bs : List Bytes} : concat md5 u ps = some bs ↔
      ps.map (fun p => u.parts p.1) = bs.map some ∧
        ∀ p ∈ ps, ∀ e, p.2 = some e → ∃ b, u.parts p.1 = some b ∧ md5 b = e := by
  induction ps generalizing bs with
  | nil => cases bs <;> simp [concat]
  | cons p ps ih =>
    obtain ⟨n, etag⟩ := p
    simp only [concat, Option.bind_eq_some_iff]
    constructor
    · rintro ⟨b, hb, h⟩
      split at h
      · rename_i he
        obtain ⟨bs', h', rfl⟩ := Option.map_eq_some_iff.mp h
        obtain ⟨h1, h2⟩ := ih.mp h'
        refine ⟨by simp [hb, h1], fun p hp e hpe => ?_⟩
        rcases List.mem_cons.mp hp with rfl | hp
        · simp only at hpe; subst hpe
          exact ⟨b, hb, (beq_iff_eq.mp he).symm⟩
        · exact h2 p hp e hpe
      · simp at h
    · rintro ⟨h1, h2⟩
      cases bs with
      | nil => simp at h1
      | cons b bs =>
        simp only [List.map_cons, List.cons.injEq] at h1
        refine ⟨b, h1.1, ?_⟩
        rw [ite_eq_left]
        · exact Option.map_eq_some_iff.mpr ⟨bs, ih.mpr ⟨h1.2, fun p hp => h2 p (by simp [hp])⟩, rfl⟩
        · cases etag with
          | none => rfl
          | some e =>
            obtain ⟨b', hb', he⟩ := h2 (n, some e) (by simp) e rfl
            obtain rfl := Option.some.inj (h1.1.symm.trans hb')
            simp [he]

/-- **An upload is completed from the parts that the client names**, each once, by
number: each is there, and is the one with the ETag that is given for it. -/
theorem complete_spec {md5 : Bytes → String} {u : Upload} {ps : List (Nat × Option String)}
    {b : Bytes} (h : complete md5 u ps = some b) : ∃ (qs : List (Nat × Option String)) (bs : List Bytes), b = bs.flatten ∧
      (qs.map (·.1)).Pairwise (· < ·) ∧ (∀ p, p ∈ qs ↔ p ∈ ps) ∧
      qs.map (fun p => u.parts p.1) = bs.map some ∧
      ∀ p ∈ ps, ∀ e, p.2 = some e → ∃ b, u.parts p.1 = some b ∧ md5 b = e := by
  obtain ⟨bs, hbs, rfl⟩ := Option.map_eq_some_iff.mp h
  obtain ⟨qs, ho, hc⟩ := Option.bind_eq_some_iff.mp hbs
  obtain ⟨h1, h2⟩ := concat_spec.mp hc
  unfold order at ho
  simp only at ho
  split at ho
  case isFalse => simp at ho
  rename_i hn
  obtain rfl := Option.some.inj ho
  have hmem : ∀ p, p ∈ ps.eraseDups.mergeSort (fun a b => decide (a.1 ≤ b.1)) ↔ p ∈ ps := by simp
  refine ⟨_, bs, rfl, ?_, hmem, h1, fun p hp => h2 p ((hmem p).mpr hp)⟩
  have hsorted : (ps.eraseDups.mergeSort (fun a b => decide (a.1 ≤ b.1))).Pairwise
      (fun a b => decide (a.1 ≤ b.1) = true) :=
    List.pairwise_mergeSort (fun a b c h h' => by simp at *; omega) (fun a b => by simp; omega) _
  have h3 := hsorted.and (List.pairwise_map.mp hn.1)
  exact List.pairwise_map.mpr (h3.imp fun ⟨h, h'⟩ => by simp at h; omega)

end Ownlab.Storage
