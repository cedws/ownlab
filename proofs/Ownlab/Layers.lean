/-!
# An image's layers

`surviving` in `ownlab-image/src/layers.rs`: which paths the layers of an image leave,
and which entry each has its content from.
-/

namespace Ownlab.Layers

abbrev Path := List String

inductive Kind
  | dir
  | file
  | symlink (absolute : Bool) (target : List String)
  deriving DecidableEq

structure Node where
  kind : Kind
  /-- The entry that made it: its layer, and its index in that. -/
  entry : Nat × Nat
  /-- The one that has its content: another one for hard links. -/
  content : Nat × Nat
  deriving DecidableEq

abbrev Fs := Path → Option Node

inductive What
  | node (k : Kind)
  | hard (target : Path)

/-- An entry of a layer's tar, its path without `.` and `/` around it. -/
structure Entry where
  dir : Path
  name : String
  what : What

def Fs.isDir (fs : Fs) (p : Path) : Prop := ∀ n, fs p = some n → n.kind = .dir

/-- `follow`: where a path leads, `out` being the part that is known. -/
def follow (fs : Fs) : Nat → Path → List String → Option Path
  | _, out, [] => some out
  | 0, _, _ :: _ => none
  | fuel + 1, out, c :: rest =>
    if c = ".." then follow fs fuel out.dropLast rest
    else match fs (out ++ [c]) with
      | none => follow fs fuel (out ++ [c]) rest
      | some n => match n.kind with
        | .dir => follow fs fuel (out ++ [c]) rest
        | .file => none
        | .symlink absolute target =>
          follow fs fuel (if absolute then [] else out) (target ++ rest)

/-- Rust counts the links it follows instead of the steps. -/
def fuel : Nat := 1000

def resolve (fs : Fs) (dir : Path) (name : String) : Option Path :=
  (follow fs fuel [] dir).map (· ++ [name])

def Fs.remove (fs : Fs) (p : Path) (keepSelf : Bool) : Fs := fun q =>
  if p <+: q ∧ ¬ (keepSelf ∧ q = p) then none else fs q

def Fs.insert (fs : Fs) (p : Path) (n : Node) : Fs := fun q => if q = p then some n else fs q

/-- What an entry hides of the layers below: a path, and whether only what is in it. -/
def hides (e : Entry) : Option (String × Bool) :=
  if e.name = ".wh..wh..opq" then some ("", true)
  else if ".wh.".toList.isPrefixOf e.name.toList then
    some (String.ofList (e.name.toList.drop 4), false)
  else none

/-- What is in no directory isn't there to be hidden. -/
def whiteout (fs : Fs) (e : Entry) : Fs :=
  match hides e with
  | none => fs
  | some (_, true) => match follow fs fuel [] e.dir with
    | none => fs
    | some p => fs.remove p true
  | some (name, false) =>
    if name = "" then fs else match resolve fs e.dir name with
    | none => fs
    | some p => fs.remove p false

def place (fs : Fs) (p : Path) (n : Node) : Fs :=
  (if n.kind = .dir then fs else fs.remove p false).insert p n

def add (fs : Fs) (at_ : Nat × Nat) (e : Entry) : Option Fs :=
  if (hides e).isSome then some fs else do
    let p ← resolve fs e.dir e.name
    match e.what with
    | .node k => some (place fs p ⟨k, at_, at_⟩)
    | .hard [] => none
    | .hard (t :: ts) =>
      let target ← resolve fs (t :: ts).dropLast ((t :: ts).getLast (by simp))
      let n ← fs target
      if n.kind = .dir then none else some (place fs p ⟨n.kind, at_, n.content⟩)

def addAll (layer : Nat) : Fs → List (Nat × Entry) → Option Fs
  | fs, [] => some fs
  | fs, (i, e) :: rest => do addAll layer (← add fs (layer, i) e) rest

def number (l : List Entry) : List (Nat × Entry) := (List.range l.length).zip l

def apply (fs : Fs) (layer : Nat) (l : List Entry) : Option Fs :=
  addAll layer (l.foldl whiteout fs) (number l)

def merge : Fs → Nat → List (List Entry) → Option Fs
  | fs, _, [] => some fs
  | fs, i, l :: rest => do merge (← apply fs i l) (i + 1) rest

/-! ## What comes out is a tree -/

/-- What anything is in is a directory, or isn't written down (and made as one). -/
def Fs.Tree (fs : Fs) : Prop :=
  ∀ p q, p <+: q → p ≠ q → (fs q).isSome → fs.isDir p

theorem follow_dirs {fs : Fs} {n : Nat} {out : Path} {todo : List String} {p : Path}
    (h : follow fs n out todo = some p) (ho : ∀ q, q <+: out → q ≠ [] → fs.isDir q) :
    ∀ q, q <+: p → q ≠ [] → fs.isDir q := by
  have snoc : ∀ {out : Path} {c : String}, (∀ q, q <+: out → q ≠ [] → fs.isDir q) →
      fs.isDir (out ++ [c]) → ∀ q, q <+: out ++ [c] → q ≠ [] → fs.isDir q := by
    intro out c ho hc q hq hn
    rcases List.prefix_concat_iff.1 hq with rfl | hq
    · simpa using hc
    · exact ho q hq hn
  induction n generalizing out todo with
  | zero =>
    cases todo with
    | nil => simp only [follow, Option.some.injEq] at h; exact h ▸ ho
    | cons c rest => simp [follow] at h
  | succ n ih =>
    cases todo with
    | nil => simp only [follow, Option.some.injEq] at h; exact h ▸ ho
    | cons c rest =>
      simp only [follow] at h
      split at h
      · exact ih h fun q hq => ho q (hq.trans (List.dropLast_prefix out))
      · split at h
        · rename_i hf
          exact ih h (snoc ho fun n hn => by rw [hf] at hn; cases hn)
        · rename_i m hf
          split at h
          · rename_i hk
            exact ih h (snoc ho fun n hn => by rw [hf] at hn; cases hn; exact hk)
          · cases h
          · split at h
            · exact ih h fun q hq hn => absurd (List.prefix_nil.1 hq) hn
            · exact ih h ho

theorem resolve_dirs {fs : Fs} {dir : Path} {name : String} {p : Path}
    (h : resolve fs dir name = some p) {q : Path} (hq : q <+: p) (hne : q ≠ p) (hn : q ≠ []) :
    fs.isDir q := by
  unfold resolve at h
  cases hf : follow fs fuel [] dir with
  | none => simp [hf] at h
  | some d =>
    simp only [hf, Option.map_some, Option.some.injEq] at h
    subst h
    rcases List.prefix_concat_iff.1 hq with rfl | hq
    · exact absurd rfl hne
    · exact follow_dirs hf (fun q hq hn => absurd (List.prefix_nil.1 hq) hn) q hq hn

theorem resolve_ne {fs : Fs} {dir : Path} {name : String} {p : Path}
    (h : resolve fs dir name = some p) : p ≠ [] := by
  unfold resolve at h
  cases hf : follow fs fuel [] dir <;> simp [hf] at h
  subst h; simp

theorem remove_some {fs : Fs} {p q : Path} {k : Bool} {n : Node}
    (h : fs.remove p k q = some n) : fs q = some n := by
  unfold Fs.remove at h; split at h
  · cases h
  · exact h

theorem Tree.remove {fs : Fs} (h : fs.Tree) (p : Path) (k : Bool) : (fs.remove p k).Tree := by
  intro a b hab hne hb n hn
  obtain ⟨m, hm⟩ := Option.isSome_iff_exists.1 hb
  exact h a b hab hne (by rw [remove_some hm]; rfl) n (remove_some hn)

/-- The root itself is never an entry. -/
def Fs.Rootless (fs : Fs) : Prop := fs [] = none

theorem Tree.place {fs : Fs} (h : fs.Tree) (hr : fs.Rootless) {p : Path} {n : Node}
    (hp : ∀ q, q <+: p → q ≠ p → q ≠ [] → fs.isDir q) (hne : p ≠ []) :
    (place fs p n).Tree ∧ (place fs p n).Rootless := by
  unfold Layers.place
  have root : ∀ g : Fs, g.Rootless → (g.insert p n).Rootless := by
    intro g hg; unfold Fs.Rootless Fs.insert; rw [ite_eq_right (Ne.symm hne)]; exact hg
  split
  · rename_i hk
    refine ⟨?_, root _ hr⟩
    intro a b hab hab' hb m hm
    unfold Fs.insert at hb hm
    split at hm
    · injection hm with hm; exact hm ▸ hk
    · split at hb
      · rename_i hbp
        by_cases ha : a = []
        · rw [ha, hr] at hm; cases hm
        · exact hp a (hbp ▸ hab) (hbp ▸ hab') ha m hm
      · exact h a b hab hab' hb m hm
  · refine ⟨?_, root _ ?_⟩
    · intro a b hab hab' hb m hm
      unfold Fs.insert at hb hm
      split at hm
      · rename_i hap
        split at hb
        · rename_i hbp; exact absurd (hap.trans hbp.symm) hab'
        · rename_i hbp
          rw [Fs.remove, ite_eq_left ⟨hap ▸ hab, by simp⟩] at hb; cases hb
      · split at hb
        · rename_i hbp
          by_cases ha : a = []
          · rw [ha] at hm; have := remove_some hm; rw [hr] at this; cases this
          · exact hp a (hbp ▸ hab) (hbp ▸ hab') ha m (remove_some hm)
        · exact Tree.remove h p false a b hab hab' hb m hm
    · unfold Fs.Rootless Fs.remove; split
      · rfl
      · exact hr

theorem whiteout_some (fs : Fs) (e : Entry) :
    whiteout fs e = fs ∨ ∃ p k, whiteout fs e = fs.remove p k := by
  unfold whiteout
  split
  · exact .inl rfl
  · split
    · exact .inl rfl
    · exact .inr ⟨_, _, rfl⟩
  · split
    · exact .inl rfl
    · split
      · exact .inl rfl
      · exact .inr ⟨_, _, rfl⟩

theorem whiteouts (fs : Fs) (l : List Entry) :
    (fs.Tree → fs.Rootless → (l.foldl whiteout fs).Tree ∧ (l.foldl whiteout fs).Rootless) ∧
      ∀ p n, l.foldl whiteout fs p = some n → fs p = some n := by
  induction l generalizing fs with
  | nil => exact ⟨fun a b => ⟨a, b⟩, fun _ _ h => h⟩
  | cons e l ih =>
    simp only [List.foldl_cons]
    obtain ⟨a, b⟩ := ih (whiteout fs e)
    rcases whiteout_some fs e with h | ⟨p, k, h⟩
    · rw [h] at a b ⊢; exact ⟨a, b⟩
    · rw [h] at a b ⊢
      refine ⟨fun t r => a (Tree.remove t p k) ?_, fun q n hq => remove_some (b q n hq)⟩
      unfold Fs.Rootless Fs.remove; split
      · rfl
      · exact r

/-- What `add` does: nothing, or it puts a node of its own at a path whose parents are
directories. -/
theorem add_some {fs fs' : Fs} {at_ : Nat × Nat} {e : Entry} (h : add fs at_ e = some fs') :
    fs' = fs ∨ ∃ p n, fs' = place fs p n ∧ n.entry = at_ ∧ resolve fs e.dir e.name = some p ∧
      (n.content = at_ ∨ ∃ q m, fs q = some m ∧ n.content = m.content ∧ n.kind = m.kind) := by
  unfold add at h
  split at h
  · injection h with h; exact .inl h.symm
  · simp only [Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨p, hp, h⟩ := h
    split at h
    · injection h with h
      exact .inr ⟨p, _, h.symm, rfl, hp, .inl rfl⟩
    · cases h
    · simp only [Option.bind_eq_some_iff] at h
      obtain ⟨q, _, m, hm, h⟩ := h
      split at h
      · cases h
      · injection h with h
        exact .inr ⟨p, _, h.symm, rfl, hp, .inr ⟨q, m, hm, rfl, rfl⟩⟩

theorem place_some {fs : Fs} {p q : Path} {n m : Node} (h : place fs p n q = some m) :
    (q = p ∧ m = n) ∨ fs q = some m := by
  unfold place Fs.insert at h
  split at h
  · rename_i hq; injection h with h; exact .inl ⟨hq, h.symm⟩
  · split at h
    · exact .inr h
    · exact .inr (remove_some h)

theorem addAll_spec {layer : Nat} {fs fs' : Fs} {l : List (Nat × Entry)}
    (h : addAll layer fs l = some fs') :
    (fs.Tree → fs.Rootless → fs'.Tree ∧ fs'.Rootless) ∧
      ∀ p n, fs' p = some n → fs p = some n ∨ n.entry.1 = layer := by
  induction l generalizing fs with
  | nil => simp only [addAll, Option.some.injEq] at h
           subst h; exact ⟨fun a b => ⟨a, b⟩, fun _ _ h => .inl h⟩
  | cons e l ih =>
    simp only [addAll, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨g, hg, h⟩ := h
    obtain ⟨a, b⟩ := ih h
    rcases add_some hg with rfl | ⟨p, n, rfl, he, hp, _⟩
    · exact ⟨a, b⟩
    · refine ⟨fun t r => ?_, fun q m hq => ?_⟩
      · obtain ⟨t', r'⟩ := Tree.place (n := n) t r
          (fun q hq hne hn => resolve_dirs hp hq hne hn) (resolve_ne hp)
        exact a t' r'
      · rcases b q m hq with hq | hq
        · rcases place_some hq with ⟨_, rfl⟩ | hq
          · exact .inr (by rw [he])
          · exact .inl hq
        · exact .inr hq

/-- **The files of an image make a tree**: nothing is in a file, or behind a link, which
`mkfs.erofs` refuses, and which would have files end up elsewhere than was meant. -/
theorem merge_tree {fs fs' : Fs} {i : Nat} {layers : List (List Entry)}
    (h : merge fs i layers = some fs') (ht : fs.Tree) (hr : fs.Rootless) : fs'.Tree := by
  induction layers generalizing fs i with
  | nil => simp only [merge, Option.some.injEq] at h; exact h ▸ ht
  | cons l rest ih =>
    simp only [merge, apply, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨g, hg, h⟩ := h
    obtain ⟨t, r⟩ := (whiteouts fs l).1 ht hr
    obtain ⟨t, r⟩ := (addAll_spec hg).1 t r
    exact ih h t r

theorem empty_tree : Fs.Tree (fun _ => none) ∧ Fs.Rootless (fun _ => none) :=
  ⟨fun _ _ _ _ h => (nomatch h), rfl⟩

/-! ## What is deleted, and what is kept -/

/-- **What a layer deletes is gone**, with all that was in it, and all else is as it was. -/
theorem whiteout_spec {fs : Fs} {e : Entry} {name : String} (hh : hides e = some (name, false))
    (hn : name ≠ "") {p : Path} (hp : resolve fs e.dir name = some p) :
    (∀ q, p <+: q → whiteout fs e q = none) ∧ ∀ q, ¬ p <+: q → whiteout fs e q = fs q := by
  constructor <;> intro q hq <;> simp [whiteout, hh, hn, hp, Fs.remove, hq]

/-- An opaque directory keeps none of what was in it, but stays. -/
theorem opaque_spec {fs : Fs} {e : Entry} {name : String} (hh : hides e = some (name, true))
    {p : Path} (hp : follow fs fuel [] e.dir = some p) :
    (∀ q, p <+: q → q ≠ p → whiteout fs e q = none) ∧
      (∀ q, ¬ p <+: q → whiteout fs e q = fs q) ∧ whiteout fs e p = fs p := by
  refine ⟨fun q hq hne => ?_, fun q hq => ?_, ?_⟩ <;> simp [whiteout, Fs.remove, *]

/-- **It stays deleted**: what a layer leaves is its own, or was there before it and is not
among what it deletes. -/
theorem deleted_stays {fs fs' : Fs} {i : Nat} {l : List Entry} (h : apply fs i l = some fs') {p : Path} {n : Node} (hp : fs' p = some n)
    (ho : n.entry.1 ≠ i) : l.foldl whiteout fs p = some n ∧ fs p = some n := by
  rcases (addAll_spec h).2 p n hp with h | h
  · exact ⟨h, (whiteouts fs l).2 p n h⟩
  · exact absurd h ho

/-- **An entry says what is at its path, and changes nothing else** than what was in a
directory it replaces. So a hard link keeps its content whatever becomes of the path it was
made from. -/
theorem place_spec (fs : Fs) (p : Path) (n : Node) :
    place fs p n p = some n ∧ (∀ q, ¬ p <+: q → place fs p n q = fs q) ∧
      ∀ q, p <+: q → q ≠ p → place fs p n q = if n.kind = .dir then fs q else none := by
  unfold place Fs.insert
  refine ⟨by simp, fun q hq => ?_, fun q hq hne => ?_⟩
  · have : q ≠ p := by rintro rfl; exact hq (List.prefix_refl _)
    rw [ite_eq_right this]; split
    · rfl
    · simp [Fs.remove, hq]
  · rw [ite_eq_right hne]; split
    · rfl
    · simp [Fs.remove, hq]

end Ownlab.Layers
