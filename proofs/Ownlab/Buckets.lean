import Ownlab.PolicyText

/-!
# What a signed S3 request may do (`dispatch` in `ownlab-s3/src/lib.rs`)

From a request whose signature is right to the buckets it touches. Paths and
`x-amz-copy-source` are given without their percent-encoding.
-/

namespace Ownlab.Buckets

open PolicyText (Text)
open Grants (splitOnce)

structure Bucket where
  project : Text
  name : Text
  deriving DecidableEq, Repr

structure Grant where
  bucket : Text
  read : Bool
  write : Bool
  deriving DecidableEq, Repr

inductive Principal
  | admin
  | workload (project : Text) (grants : List Grant)

inductive Method
  | get | head | put | delete | post | other
  deriving DecidableEq, Repr

structure Request where
  method : Method
  host : Text
  path : Text
  /-- Parameters that say what is meant. -/
  delete : Bool
  uploads : Bool
  uploadId : Bool
  partNumber : Bool
  /-- Something of the object other than its data, such as `tagging` or `acl`. -/
  sub : Bool
  copySource : Option Text

/-! ## Which bucket -/

def suffix : Text := ".s3.ownlab.internal".toList

def dropSlash : Text → Text
  | '/' :: s => s
  | s => s

def nonempty (s : Text) : Option Text := if s = [] then none else some s

/-- `target`: the bucket's name and the key. -/
def target (host path : Text) : Option Text × Option Text :=
  let host := host.takeWhile (· != ':')
  let rest := dropSlash path
  if suffix.isSuffixOf host && host.length ≠ suffix.length then
    (some (host.take (host.length - suffix.length)), nonempty rest)
  else match splitOnce '/' rest with
    | some (b, k) => (some b, nonempty k)
    | none => (nonempty rest, none)

/-- `resolve_bucket`. -/
def resolve : Principal → Text → Bucket
  | .workload project _, name => ⟨project, name⟩
  | .admin, name => match splitOnce '.' name with
    | some (p, b) => ⟨p, b⟩
    | none => ⟨"default".toList, name⟩

/-- `copy_source`. -/
def copySource (s : Text) : Option (Text × Text) :=
  (splitOnce '/' (dropSlash (s.takeWhile (· != '?')))).bind fun (b, k) =>
    if b = [] ∨ k = [] then none else some (b, k)

/-! ## What is allowed -/

/-- What grants are for: `write` or not. -/
def may (p : Principal) (name : Text) (write : Bool) : Bool :=
  match p with
  | .admin => true
  | .workload _ grants => grants.any fun g => g.bucket == name && if write then g.write else g.read

/-- Whether there is any grant on the bucket. -/
def knows (p : Principal) (name : Text) : Bool :=
  match p with
  | .admin => true
  | .workload _ grants => grants.any (·.bucket == name)

/-- What `list_buckets` shows. -/
def visible (p : Principal) (all : List Bucket) : List Text :=
  all.filterMap fun b => match p with
    | .admin => some (if b.project = "default".toList then b.name else b.project ++ '.' :: b.name)
    | .workload project _ => if b.project = project && knows p b.name then some b.name else none

inductive Refusal
  | denied | noBucket | bad | unsupported
  deriving DecidableEq, Repr

inductive Op
  | look | get | put | delete | deleteMany | upload | copy (source : Bucket)
  | copyPart (source : Bucket)
  deriving DecidableEq, Repr

inductive Answer
  | buckets (names : List Text)
  | refused (why : Refusal)
  | does (op : Op) (on : Bucket)
  deriving DecidableEq, Repr

def when (ok : Bool) (a : Answer) : Answer := if ok then a else .refused .denied

/-- `dispatch`, up to what the store says. -/
def answer (p : Principal) (all : List Bucket) (r : Request) : Answer :=
  let (name, key) := target r.host r.path
  match name with
  | none => if r.method = .get then .buckets (visible p all) else .refused .bad
  | some name =>
    let b := resolve p name
    let read := when (may p b.name false)
    let write := when (may p b.name true)
    if !knows p b.name then .refused .denied
    else if b ∉ all then .refused .noBucket
    else match r.method, key with
      | .head, none => read (.does .look b)
      | .get, none => read (.does .look b)
      | .put, none => .refused .denied
      | .delete, none => .refused .denied
      | .post, none => if r.delete then write (.does .deleteMany b) else .refused .unsupported
      | .get, some _ => read (if r.sub || r.uploadId then .refused .unsupported else .does .get b)
      | .head, some _ => read (if r.sub || r.uploadId then .refused .unsupported else .does .get b)
      | .put, some _ => write <|
        if r.sub then .refused .unsupported
        else if r.partNumber && r.uploadId then
          match r.copySource with
          | none => .does .upload b
          | some src => match copySource src with
            | none => .refused .bad
            | some (src, _) =>
              let src := resolve p src
              when (may p src.name false) <|
                if src ∉ all then .refused .noBucket else .does (.copyPart src) b
        else if r.partNumber || r.uploadId then .refused .bad
        else match r.copySource with
          | none => .does .put b
          | some src => match copySource src with
            | none => .refused .bad
            | some (src, _) =>
              let src := resolve p src
              when (may p src.name false) <|
                if src ∉ all then .refused .noBucket else .does (.copy src) b
      | .delete, some _ => write <|
        if r.sub then .refused .unsupported else .does (if r.uploadId then .upload else .delete) b
      | .post, some _ => write (if r.uploads || r.uploadId then .does .upload b else .refused .bad)
      | .other, _ => .refused .unsupported

/-! ## Theorems -/

theorem of_when {ok : Bool} {a a' : Answer} (h : when ok a = a') (hd : a' ≠ .refused .denied) :
    a = a' := by
  unfold when at h
  split at h
  · exact h
  · exact absurd h.symm hd

/-- **An object is only written or deleted by a request for just that**: not by one for its
tags, say, or for a part of an upload. -/
theorem only_meant {p : Principal} {all : List Bucket} {r : Request} {op : Op} {b : Bucket}
    (h : answer p all r = .does op b) :
    (op = .put → r.method = .put ∧ r.sub = false ∧ r.uploadId = false ∧ r.partNumber = false ∧
      r.copySource = none) ∧
    (∀ src, op = .copy src → r.method = .put ∧ r.sub = false ∧ r.uploadId = false ∧
      r.partNumber = false ∧ r.copySource.isSome) ∧
    (op = .delete → r.method = .delete ∧ r.sub = false ∧ r.uploadId = false) ∧
    (op = .get → r.sub = false ∧ r.uploadId = false) := by
  unfold answer at h
  simp only at h
  split at h
  · split at h <;> cases h
  · split at h
    · cases h
    · split at h
      · cases h
      · split at h
        all_goals try cases h; done
        case h_5 => split at h
                    · have h := of_when h (by simp); cases h; simp
                    · cases h
        case h_8 =>
          have h := of_when h (by simp)
          split at h
          · cases h
          split at h
          · split at h
            · cases h; simp
            split at h
            · cases h
            have h := of_when h (by simp)
            split at h <;> cases h
            simp
          split at h
          · cases h
          split at h
          · cases h; simp_all
          split at h
          · cases h
          have h := of_when h (by simp)
          split at h <;> cases h
          simp_all
        case h_10 | h_9 | h_6 | h_7 | h_1 | h_2 =>
          have h := of_when h (by simp)
          repeat' split at h
          all_goals cases h
          all_goals simp_all

/-- The buckets that are touched, and whether they are written to. -/
def Answer.uses : Answer → List (Bucket × Bool)
  | .does (.copy src) b | .does (.copyPart src) b => [(src, false), (b, true)]
  | .does .look b | .does .get b => [(b, false)]
  | .does _ b => [(b, true)]
  | _ => []

/-- What the operator may do, or a workload has a grant for: in its own project. -/
def Allowed (p : Principal) (b : Bucket) (write : Bool) : Prop :=
  match p with
  | .admin => True
  | .workload project grants => b.project = project ∧
      ∃ g ∈ grants, g.bucket = b.name ∧ (if write then g.write else g.read) = true

theorem may_allowed {p : Principal} {name : Text} {w : Bool} (h : may p (resolve p name).name w = true) :
    Allowed p (resolve p name) w := by
  cases p with
  | admin => trivial
  | workload project grants =>
    simp only [may, List.any_eq_true, Bool.and_eq_true, beq_iff_eq] at h
    obtain ⟨g, hg, h1, h2⟩ := h
    exact ⟨rfl, g, hg, h1, h2⟩

theorem when_uses {ok : Bool} {a : Answer} {u : Bucket × Bool} (h : u ∈ (when ok a).uses) :
    ok = true ∧ u ∈ a.uses := by
  cases ok <;> simp_all [when, Answer.uses]

/-- **A workload reads and writes only what it has a grant for, in its own
project**, and nothing is done to a bucket that isn't there. -/
theorem uses_allowed {p : Principal} {all : List Bucket} {r : Request} {b : Bucket} {w : Bool}
    (h : (b, w) ∈ (answer p all r).uses) : Allowed p b w ∧ b ∈ all := by
  unfold answer at h
  generalize target r.host r.path = t at h
  obtain ⟨name, key⟩ := t
  cases name with
  | none => simp only at h; split at h <;> simp [Answer.uses] at h
  | some name =>
    simp only at h
    split at h
    · simp [Answer.uses] at h
    split at h
    · simp [Answer.uses] at h
    rename_i hin
    have hin : resolve p name ∈ all := Decidable.not_not.mp hin
    split at h
    case h_8 =>
      obtain ⟨hw, h⟩ := when_uses h
      split at h
      · simp [Answer.uses] at h
      split at h
      · split at h
        · simp [Answer.uses] at h; obtain ⟨rfl, rfl⟩ := h; exact ⟨may_allowed hw, hin⟩
        split at h
        · simp [Answer.uses] at h
        obtain ⟨hr, h⟩ := when_uses h
        split at h
        · simp [Answer.uses] at h
        rename_i hsrc
        simp [Answer.uses] at h
        rcases h with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
        · exact ⟨may_allowed hr, Decidable.not_not.mp hsrc⟩
        · exact ⟨may_allowed hw, hin⟩
      split at h
      · simp [Answer.uses] at h
      split at h
      · simp [Answer.uses] at h; obtain ⟨rfl, rfl⟩ := h; exact ⟨may_allowed hw, hin⟩
      split at h
      · simp [Answer.uses] at h
      obtain ⟨hr, h⟩ := when_uses h
      split at h
      · simp [Answer.uses] at h
      rename_i hsrc
      simp [Answer.uses] at h
      rcases h with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
      · exact ⟨may_allowed hr, Decidable.not_not.mp hsrc⟩
      · exact ⟨may_allowed hw, hin⟩
    all_goals
      first
      | (simp [Answer.uses] at h; done)
      | (obtain ⟨hw, h⟩ := when_uses h
         first
         | (simp [Answer.uses] at h; obtain ⟨rfl, rfl⟩ := h; exact ⟨may_allowed hw, hin⟩)
         | ((repeat' split at h) <;> simp [Answer.uses] at h
            all_goals (obtain ⟨rfl, rfl⟩ := h; exact ⟨may_allowed hw, hin⟩)))
      | (split at h
         · obtain ⟨hw, h⟩ := when_uses h
           simp [Answer.uses] at h; obtain ⟨rfl, rfl⟩ := h; exact ⟨may_allowed hw, hin⟩
         · simp [Answer.uses] at h)

/-- The buckets a workload may know of. -/
def known (p : Principal) (all : List Bucket) : List Bucket :=
  all.filter fun b => match p with
    | .admin => true
    | .workload project _ => b.project = project && knows p b.name

theorem mem_known {p : Principal} {all : List Bucket} {name : Text}
    (h : knows p (resolve p name).name = true) : resolve p name ∈ known p all ↔ resolve p name ∈ all := by
  unfold known
  rw [List.mem_filter]
  cases p with
  | admin => simp
  | workload => simp_all [resolve]

theorem visible_known (p : Principal) (all : List Bucket) : visible p (known p all) = visible p all := by
  unfold visible known
  rw [List.filterMap_filter]
  congr 1
  funext b
  cases p with
  | admin => simp
  | workload project gs => simp only; split <;> simp_all

theorem may_knows {p : Principal} {name : Text} {w : Bool} (h : may p name w = true) :
    knows p name = true := by
  cases p with
  | admin => rfl
  | workload project gs =>
    simp only [may, knows, List.any_eq_true, Bool.and_eq_true] at h ⊢
    obtain ⟨g, hg, h1, _⟩ := h
    exact ⟨g, hg, h1⟩

theorem answer_known (p : Principal) (all : List Bucket) (r : Request) :
    answer p (known p all) r = answer p all r := by
  unfold answer
  generalize target r.host r.path = t
  obtain ⟨name, key⟩ := t
  cases name with
  | none => simp only [visible_known]
  | some name =>
    simp only
    by_cases hk : knows p (resolve p name).name = true
    · simp only [mem_known hk, hk]
      have hcopy (src : Text) (a : Answer) :
          when (may p (resolve p src).name false)
            (if resolve p src ∉ known p all then .refused .noBucket else a) =
          when (may p (resolve p src).name false)
            (if resolve p src ∉ all then .refused .noBucket else a) := by
        by_cases hm : may p (resolve p src).name false = true
        · simp only [mem_known (may_knows hm)]
        · simp [when, hm]
      simp only [hcopy]
    · simp [hk]

/-- **Whether there is a bucket that a workload has no grant for, or one of another
project, it can't tell** from any answer. -/
theorem hidden {p : Principal} {all all' : List Bucket} (h : known p all = known p all')
    (r : Request) : answer p all r = answer p all' r := by
  rw [← answer_known p all, ← answer_known p all', h]

theorem splitOnce_none {c : Char} {s : Text} (h : c ∉ s) : splitOnce c s = none := by
  induction s with
  | nil => rfl
  | cons x s ih =>
    simp only [List.mem_cons, not_or] at h
    simp [splitOnce, Ne.symm h.1, ih h.2]

theorem splitOnce_append {c : Char} {a b : Text} (h : c ∉ a) : splitOnce c (a ++ c :: b) = some (a, b) := by
  induction a with
  | nil => simp [splitOnce]
  | cons x a ih =>
    simp only [List.mem_cons, not_or] at h
    simp [splitOnce, Ne.symm h.1, ih h.2]

/-- **Every bucket that is listed can be asked for by the name it is listed with**,
if names of projects and buckets have no dot, as is checked when they are made. -/
theorem visible_resolves {p : Principal} {all : List Bucket}
    (hdot : ∀ b ∈ all, '.' ∉ b.project ∧ '.' ∉ b.name) {name : Text} (h : name ∈ visible p all) :
    resolve p name ∈ known p all := by
  obtain ⟨b, hb, h⟩ := List.mem_filterMap.mp h
  obtain ⟨h1, h2⟩ := hdot b hb
  cases p with
  | admin =>
    simp only [Option.some.injEq] at h
    split at h
    · rename_i hp; subst h
      simp only [resolve, splitOnce_none h2, known, List.mem_filter, and_true]
      rw [← hp]; exact hb
    · subst h
      simp only [resolve, splitOnce_append h1, known, List.mem_filter, and_true]
      exact hb
  | workload project gs =>
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    split at h
    · rename_i hc
      obtain rfl := Option.some.inj h
      obtain ⟨rfl, hk⟩ := hc
      simp [known, resolve, hb, hk]
    · simp at h

theorem takeWhile_all {c : Char} {s : Text} (h : c ∉ s) : s.takeWhile (· != c) = s := by
  induction s with
  | nil => rfl
  | cons x s ih =>
    simp only [List.mem_cons, not_or] at h
    simp [Ne.symm h.1, ih h.2]

/-- **A bucket is the same in the host and in the path**: the two ways clients
write a request. -/
theorem target_styles {host bucket key : Text} (h1 : bucket ≠ []) (h2 : ':' ∉ bucket) (h3 : '/' ∉ bucket)
    (hhost : suffix.isSuffixOf (host.takeWhile (· != ':')) = false) :
    target (bucket ++ suffix) ('/' :: key) = target host ('/' :: bucket ++ '/' :: key) := by
  have hs : ':' ∉ suffix := by decide
  have : 0 < bucket.length := List.length_pos_iff.mpr h1
  unfold target
  rw [takeWhile_all (by simp [h2, hs] : ':' ∉ bucket ++ suffix)]
  simp only [hhost, Bool.false_and, List.cons_append, dropSlash, splitOnce_append h3,
    List.length_append]
  rw [ite_eq_left (by simp; omega)]
  simp

end Ownlab.Buckets
