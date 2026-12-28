/-!
# Sets of address ranges (`range_elements` in `ownlab-nft`)

The kernel keeps a set of plain ranges as a sorted list of boundaries: each
range's first address, and a marker one past its last. An address is in the set
if the last boundary at or before it is a start. ownlab uses such sets for the
non-public ranges.
-/

namespace Ownlab.Ranges

/-- First and last address. -/
abbrev Span := Nat × Nat

/-- A boundary: an address, and whether it ends a range. -/
abbrev Boundary := Nat × Bool

/-- The fold over the sorted spans: `cur` is the range being grown
(`merged.last_mut()`). `max` is the last address there is; the Rust code's
`saturating_add` matters only there. -/
def mergeFrom (cur : Span) : List Span → List Span
  | [] => [cur]
  | s :: rest =>
    if s.1 ≤ cur.2 + 1 then mergeFrom (cur.1, Nat.max cur.2 s.2) rest
    else cur :: mergeFrom s rest

def merge : List Span → List Span
  | [] => []
  | s :: rest => mergeFrom s rest

def le (a b : Span) : Bool := a.1 < b.1 || (a.1 == b.1 && a.2 ≤ b.2)

def boundaries (max : Nat) : List Span → List Boundary
  | [] => []
  | (s, e) :: rest =>
    (s, false) :: (if e < max then [(e + 1, true)] else []) ++ boundaries max rest

/-- `range_elements`. -/
def elements (max : Nat) (spans : List Span) : List Boundary :=
  boundaries max (merge (spans.mergeSort le))

/-- What the kernel answers for address `x`: whether the last boundary at or
before it starts a range. -/
def lookup (x : Nat) (bs : List Boundary) : Bool :=
  match (bs.filter (·.1 ≤ x)).getLast? with
  | some (_, isEnd) => !isEnd
  | none => false

/-- `x` is in one of `spans`. -/
def In (x : Nat) (spans : List Span) : Prop := ∃ s ∈ spans, s.1 ≤ x ∧ x ≤ s.2

/-- What a merged list is: well-formed ranges in order, with a gap between any
two. -/
def Separated : List Span → Prop
  | [] => True
  | s :: rest => s.1 ≤ s.2 ∧ (∀ t ∈ rest, s.2 + 1 < t.1) ∧ Separated rest

theorem mergeFrom_spec (cur : Span) (rest : List Span)
    (hcur : cur.1 ≤ cur.2) (hrest : ∀ s ∈ rest, s.1 ≤ s.2)
    (hle : ∀ s ∈ rest, cur.1 ≤ s.1) (hsorted : rest.Pairwise (·.1 ≤ ·.1)) :
    Separated (mergeFrom cur rest) ∧ (∀ s ∈ mergeFrom cur rest, cur.1 ≤ s.1) ∧
      ∀ x, In x (mergeFrom cur rest) ↔ In x (cur :: rest) := by
  induction rest generalizing cur with
  | nil => simp [mergeFrom, Separated, hcur]
  | cons s rest ih =>
    have hs := hrest s (by simp)
    have hcs := hle s (by simp)
    have hrest' : ∀ t ∈ rest, t.1 ≤ t.2 := fun t ht => hrest t (by simp [ht])
    rw [List.pairwise_cons] at hsorted
    unfold mergeFrom
    split
    · rename_i h
      have hm : Nat.max cur.2 s.2 = max cur.2 s.2 := rfl
      obtain ⟨h1, h2, h3⟩ := ih (cur.1, Nat.max cur.2 s.2) (by simp only [hm]; omega) hrest'
        (fun t ht => hle t (by simp [ht])) hsorted.2
      refine ⟨h1, h2, fun x => (h3 x).trans ?_⟩
      simp only [In, List.mem_cons, exists_eq_or_imp, hm]
      constructor
      · rintro (h | h)
        · by_cases hx : x ≤ cur.2
          · exact .inl (by omega)
          · exact .inr (.inl (by omega))
        · exact .inr (.inr h)
      · rintro (h | h | h)
        · exact .inl (by omega)
        · exact .inl (by omega)
        · exact .inr h
    · rename_i h
      obtain ⟨h1, h2, h3⟩ := ih s hs hrest' hsorted.1 hsorted.2
      refine ⟨⟨hcur, fun t ht => ?_, h1⟩, ?_, fun x => ?_⟩
      · have := h2 t ht; omega
      · intro t ht
        rcases List.mem_cons.mp ht with rfl | ht
        · exact Nat.le_refl _
        · exact Nat.le_trans hcs (h2 t ht)
      · have := h3 x
        simp only [In, List.mem_cons, exists_eq_or_imp] at this ⊢
        rw [this]

theorem merge_spec (spans : List Span) (h : ∀ s ∈ spans, s.1 ≤ s.2)
    (hsorted : spans.Pairwise (·.1 ≤ ·.1)) :
    Separated (merge spans) ∧ ∀ x, In x (merge spans) ↔ In x spans := by
  cases spans with
  | nil => simp [merge, Separated]
  | cons s rest =>
    rw [List.pairwise_cons] at hsorted
    have := mergeFrom_spec s rest (h s (by simp)) (fun t ht => h t (by simp [ht])) hsorted.1
      hsorted.2
    exact ⟨this.1, this.2.2⟩

theorem boundaries_after {m x : Nat} {l : List Span} (h : ∀ s ∈ l, x < s.1) (hs : Separated l) :
    (boundaries m l).filter (·.1 ≤ x) = [] := by
  induction l with
  | nil => rfl
  | cons s l ih =>
    obtain ⟨a, b⟩ := s
    have h1 := h (a, b) (by simp)
    have h2 : a ≤ b := hs.1
    have := ih (fun t ht => h t (by simp [ht])) hs.2.2
    simp only at h1
    have ha : ¬ a ≤ x := by omega
    have hb : ¬ b + 1 ≤ x := by omega
    simp only [boundaries, List.filter_append, List.filter_cons, this]
    by_cases hm : b < m <;> simp [ha, hb, hm]

theorem lookup_boundaries {m x : Nat} {l : List Span} (hs : Separated l)
    (hm : ∀ s ∈ l, s.2 ≤ m) (hx : x ≤ m) : lookup x (boundaries m l) = true ↔ In x l := by
  induction l with
  | nil => simp [lookup, boundaries, In]
  | cons s l ih =>
    obtain ⟨a, b⟩ := s
    have ih := ih hs.2.2 fun t ht => hm t (by simp [ht])
    have hab : a ≤ b := hs.1
    have hgap : ∀ t ∈ l, b + 1 < t.1 := hs.2.1
    simp only [In, List.mem_cons, exists_eq_or_imp]
    by_cases hin : x ≤ b
    · -- Nothing after this range starts by `x`.
      have hnil := boundaries_after (m := m) (x := x) (l := l)
        (fun t ht => by have := hgap t ht; omega) hs.2.2
      have hno : ¬ ∃ t ∈ l, t.1 ≤ x ∧ x ≤ t.2 := by
        rintro ⟨t, ht, h, _⟩; have := hgap t ht; omega
      have hb : ¬ b + 1 ≤ x := by omega
      simp only [hno, or_false]
      simp only [boundaries, lookup, List.filter_append, List.filter_cons, hnil]
      by_cases ha : a ≤ x <;> by_cases hm : b < m <;> simp [ha, hm, hin, hb]
    · -- This range is over: what comes after it decides.
      have hbm : b < m := by omega
      have h1 : a ≤ x := by omega
      have h2 : b + 1 ≤ x := by omega
      have hnot : ¬ (a ≤ x ∧ x ≤ b) := by omega
      simp only [hnot, false_or]
      rw [show (∃ t ∈ l, t.1 ≤ x ∧ x ≤ t.2) ↔ In x l from Iff.rfl, ← ih]
      simp only [boundaries, lookup, List.filter_append, List.filter_cons, h1, h2, hbm,
        decide_true, ↓reduceIte, List.filter_nil]
      cases (boundaries m l).filter (·.1 ≤ x) with
      | nil => simp
      | cons c cs => simp [List.getLast?_cons_cons]

theorem le_trans' (a b c : Span) (h1 : le a b = true) (h2 : le b c = true) : le a c = true := by
  simp only [le, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at *
  omega

theorem le_total' (a b : Span) : (le a b || le b a) = true := by
  simp only [le, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at *
  omega

/-- **The kernel finds an address in the set exactly if one of the ranges has
it**, however the ranges overlap, touch, or are ordered. -/
theorem lookup_elements {m x : Nat} {spans : List Span}
    (h : ∀ s ∈ spans, s.1 ≤ s.2 ∧ s.2 ≤ m) (hx : x ≤ m) :
    lookup x (elements m spans) = true ↔ In x spans := by
  have hmem {s} : s ∈ spans.mergeSort le ↔ s ∈ spans := List.mem_mergeSort
  have hsorted : (spans.mergeSort le).Pairwise (·.1 ≤ ·.1) :=
    (List.pairwise_mergeSort le_trans' le_total' spans).imp fun {a b} h => by
      simp only [le, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
      omega
  obtain ⟨hsep, hin⟩ := merge_spec _ (fun s hs => (h s (hmem.mp hs)).1) hsorted
  have hspans : In x (spans.mergeSort le) ↔ In x spans := by simp only [In, hmem]
  -- No merged range ends past the last address: the end is an address in it.
  have hmax : ∀ s ∈ merge (spans.mergeSort le), s.2 ≤ m := by
    intro s hs
    have wf : ∀ {l}, Separated l → ∀ s ∈ l, s.1 ≤ s.2 := by
      intro l hl
      induction l with
      | nil => simp
      | cons t l ih =>
        intro s hs
        rcases List.mem_cons.mp hs with rfl | hs
        · exact hl.1
        · exact ih hl.2.2 s hs
    obtain ⟨t, ht, _, h2⟩ := (hin s.2).mp ⟨s, hs, wf hsep s hs, Nat.le_refl _⟩
    exact Nat.le_trans h2 (h t (hmem.mp ht)).2
  exact (lookup_boundaries hsep hmax hx).trans ((hin x).trans hspans)

end Ownlab.Ranges
