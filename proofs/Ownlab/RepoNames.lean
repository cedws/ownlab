/-!
# Names in the registry

`valid_repository` and `valid_tag` in `ownlab-registry/src/names.rs`. Whoever may push
chooses them, and the registry's files are at paths made of them.
-/

namespace Ownlab.RepoNames

def alnum (c : Char) : Bool := ('a' ≤ c && c ≤ 'z') || ('0' ≤ c && c ≤ '9')

def separator (s : List Char) : Bool :=
  s == ['.'] || s == ['_'] || s == ['_', '_'] || s.all (· == '-')

/-- The rest of a component, `sep` being what came since the last letter or digit. -/
def rest (sep : List Char) : List Char → Bool
  | [] => sep.isEmpty
  | c :: cs =>
    if alnum c then (sep.isEmpty || separator sep) && rest [] cs else rest (sep ++ [c]) cs

/-- `valid_component`. -/
def component : List Char → Bool
  | [] => false
  | c :: cs => alnum c && rest [] cs

/-- `str::split('/')`. -/
def split : List Char → List (List Char)
  | [] => [[]]
  | c :: cs =>
    if c = '/' then [] :: split cs
    else match split cs with
      | [] => [[c]]
      | w :: ws => (c :: w) :: ws

/-- `valid_repository`. -/
def repository (s : List Char) : Bool :=
  !s.isEmpty && s.length ≤ 255 && (split s).all component

def tagChar (c : Char) : Bool :=
  alnum c || ('A' ≤ c && c ≤ 'Z') || c == '_' || c == '.' || c == '-'

/-- `valid_tag`. -/
def tag : List Char → Bool
  | [] => false
  | c :: cs => cs.length < 128 && tagChar c && c != '.' && c != '-' && cs.all tagChar

/-- **Each part of a repository's name is a directory of its own**: not empty, `.` or
`..`, and not one that the registry keeps its own files in, which start with `_`. So
nobody gets out of the registry's directory, and `a/_manifests` isn't both a repository
and what is in another. -/
theorem component_plain {s w : List Char} (h : repository s = true) (hw : w ∈ split s) :
    ∃ c cs, w = c :: cs ∧ alnum c = true ∧ c ≠ '.' ∧ c ≠ '_' := by
  simp only [repository, Bool.and_eq_true, List.all_eq_true] at h
  have := h.2 w hw
  cases w with
  | nil => simp [component] at this
  | cons c cs =>
    simp only [component, Bool.and_eq_true] at this
    refine ⟨c, cs, rfl, this.1, ?_, ?_⟩ <;> (rintro rfl; exact absurd this.1 (by decide))

/-- A tag is a file of its own, too. -/
theorem tag_plain {s : List Char} (h : tag s = true) :
    s ≠ [] ∧ s.head? ≠ some '.' ∧ '/' ∉ s ∧ s.length ≤ 128 := by
  cases s with
  | nil => simp [tag] at h
  | cons c cs =>
    simp only [tag, Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne, List.all_eq_true] at h
    obtain ⟨⟨⟨⟨hl, hc⟩, hd⟩, _⟩, ha⟩ := h
    refine ⟨by simp, by simpa using hd, fun hs => ?_, by simp; omega⟩
    rcases List.mem_cons.1 hs with rfl | hs
    · exact absurd hc (by decide)
    · exact absurd (ha _ hs) (by decide)

theorem split_ne (s : List Char) : split s ≠ [] := by
  cases s with
  | nil => simp [split]
  | cons c cs => unfold split; split <;> (try split) <;> simp

/-- **No two names share a path.** -/
theorem split_inj {a b : List Char} (h : split a = split b) : a = b := by
  have join : ∀ s, ['/'].intercalate (split s) = s := by
    intro s
    induction s with
    | nil => rfl
    | cons c cs ih =>
      unfold split
      cases hs : split cs with
      | nil => exact absurd hs (split_ne cs)
      | cons w ws =>
        rw [hs] at ih
        split
        · rename_i e; subst e
          simp only [List.intercalate, List.intersperse] at ih ⊢
          simp [ih]
        · cases ws with
          | nil => simp only [List.intercalate, List.intersperse] at ih ⊢; simpa using ih
          | cons v vs => simp only [List.intercalate, List.intersperse] at ih ⊢; simpa using ih
  rw [← join a, h, join b]

end Ownlab.RepoNames
