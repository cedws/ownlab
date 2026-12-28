import Ownlab.PolicyText

/-!
# Listing a bucket (`list_index` in `ownlab-s3/src/store.rs`)

Keys are compared by character, which for UTF-8 is the same as by byte.
-/

namespace Ownlab.Listing

open PolicyText (Text)

/-- Where `d` ends in `s`, the first time it is there. -/
def findEnd (d : Text) : Text → Option Nat
  | [] => if d = [] then some 0 else none
  | c :: s => if d.isPrefixOf (c :: s) then some d.length else (findEnd d s).map (· + 1)

/-- A key's common prefix, if it rolls up into one. -/
def rolledUp (pre : Text) (delimiter : Option Text) (key : Text) : Option Text :=
  delimiter.bind fun d => (findEnd d (key.drop pre.length)).map fun n => key.take (pre.length + n)

/-- A key's place in the listing. -/
def position (pre : Text) (delimiter : Option Text) (key : Text) : Text :=
  (rolledUp pre delimiter key).getD key

structure Page where
  /-- Keys and common prefixes, in order; `true` for a prefix. -/
  entries : List (Text × Bool)
  truncated : Bool
  next : Option Text
  deriving DecidableEq, Repr

/-- The loop of `list_index`. `last` is the last common prefix, `n` how many more
entries fit, `marker` the last entry. -/
def loop (pre : Text) (delimiter : Option Text) (after : Option Text) :
    List Text → (n : Nat) → (last marker : Option Text) → Page
  | [], _, _, _ => ⟨[], false, none⟩
  | key :: keys, n, last, marker =>
    if !pre.isPrefixOf key then ⟨[], false, none⟩ else
    let cp := rolledUp pre delimiter key
    let pos := cp.getD key
    if after.any (fun a => decide (pos ≤ a)) || (cp.isSome && cp == last) then
      loop pre delimiter after keys n last marker
    else match n with
      | 0 => ⟨[], true, marker⟩
      | n + 1 =>
        let page := loop pre delimiter after keys n (if cp.isSome then cp else last) (some pos)
        { page with entries := (pos, cp.isSome) :: page.entries }

/-- `list_index`, of the keys in order. -/
def page (index : List Text) (pre : Text) (delimiter after : Option Text) (max : Nat) : Page :=
  if max = 0 then ⟨[], false, none⟩ else
  let start := match after with
    | none => pre
    | some a => if a ≤ pre then pre else a
  loop pre delimiter after (index.dropWhile (fun k => decide (k < start))) max none none

/-! ## Order -/

theorem le_of_prefix {p s : Text} (h : p <+: s) : p ≤ s := by
  induction p generalizing s with
  | nil => simp
  | cons c p ih =>
    obtain ⟨t, rfl⟩ := h
    exact List.cons_le_cons_iff.mpr (.inr ⟨rfl, ih ⟨t, rfl⟩⟩)

/-- What is between a text and one that starts with it starts with it too. -/
theorem prefix_between {p a b : Text} (h1 : p ≤ a) (h2 : a ≤ b) (h : p <+: b) : p <+: a := by
  induction p generalizing a b with
  | nil => exact List.nil_prefix
  | cons c p ih =>
    obtain ⟨t, rfl⟩ := h
    cases a with
    | nil => simp at h1
    | cons x a =>
      rw [List.cons_append] at h2
      rcases List.cons_le_cons_iff.mp h1 with h3 | ⟨rfl, h3⟩
      · rcases List.cons_le_cons_iff.mp h2 with h4 | ⟨rfl, _⟩
        · exact absurd (Std.lt_trans h3 h4) (Std.lt_irrefl)
        · exact absurd h3 Std.lt_irrefl
      · rcases List.cons_le_cons_iff.mp h2 with h4 | ⟨_, h4⟩
        · exact absurd h4 Std.lt_irrefl
        · exact List.cons_prefix_cons.mpr ⟨rfl, ih h3 h4 ⟨t, rfl⟩⟩

/-! ## Common prefixes -/

theorem findEnd_nil (s : Text) : findEnd [] s = some 0 := by cases s <;> simp [findEnd]

theorem findEnd_le {d s : Text} {n : Nat} (h : findEnd d s = some n) : d.length ≤ n ∧ n ≤ s.length := by
  induction s generalizing n with
  | nil => simp [findEnd] at h; obtain ⟨rfl, rfl⟩ := h; simp
  | cons c s ih =>
    unfold findEnd at h
    split at h
    · rename_i hp
      obtain rfl := Option.some.inj h
      exact ⟨Nat.le_refl _, (List.isPrefixOf_iff_prefix.mp hp).length_le⟩
    · obtain ⟨m, hm, rfl⟩ := Option.map_eq_some_iff.mp h
      have := ih hm
      simp; omega

/-- It is found at the same place in all that starts alike. -/
theorem findEnd_prefix {d s t : Text} {n : Nat} (h : findEnd d s = some n) (ht : s.take n <+: t) :
    findEnd d t = some n := by
  induction s generalizing n t with
  | nil => simp [findEnd] at h; obtain ⟨rfl, rfl⟩ := h; exact findEnd_nil t
  | cons c s ih =>
    have hle := findEnd_le h
    unfold findEnd at h
    split at h
    · rename_i hp
      obtain rfl := Option.some.inj h
      rw [← List.prefix_iff_eq_take.mp (List.isPrefixOf_iff_prefix.mp hp)] at ht
      cases t with
      | nil => simp at ht; simp [findEnd, ht]
      | cons y t => simp [findEnd, List.isPrefixOf_iff_prefix.mpr ht]
    · rename_i hp
      obtain ⟨m, hm, rfl⟩ := Option.map_eq_some_iff.mp h
      rw [List.take_succ_cons] at ht
      cases t with
      | nil => simp at ht
      | cons y t =>
        obtain ⟨rfl, ht'⟩ := List.cons_prefix_cons.mp ht
        have hd : ¬ d.isPrefixOf (c :: t) = true := fun hd => hp <| by
          have h1 := List.isPrefixOf_iff_prefix.mp hd
          have h2 : c :: s.take m <+: c :: t := List.cons_prefix_cons.mpr ⟨rfl, ht'⟩
          have h3 := List.prefix_of_prefix_length_le h1 h2 (by
            have := (findEnd_le hm).2
            simp; omega)
          exact List.isPrefixOf_iff_prefix.mpr
            (h3.trans (List.cons_prefix_cons.mpr ⟨rfl, List.take_prefix _ _⟩))
        simp [findEnd, hd, ih hm ht']

variable {pre : Text} {delimiter : Option Text}

theorem rolledUp_spec {k p : Text} (hk : pre <+: k) (h : rolledUp pre delimiter k = some p) :
    p <+: k ∧ ∀ k', p <+: k' → rolledUp pre delimiter k' = some p := by
  obtain ⟨r, rfl⟩ := hk
  obtain ⟨d, rfl, h⟩ := Option.bind_eq_some_iff.mp h
  obtain ⟨n, hn, rfl⟩ := Option.map_eq_some_iff.mp h
  rw [List.drop_left] at hn
  have htake : (pre ++ r).take (pre.length + n) = pre ++ r.take n := by
    rw [List.take_append, List.take_of_length_le (by omega)]; simp
  refine ⟨List.take_prefix _ _, fun k' h' => ?_⟩
  rw [htake] at h' ⊢
  obtain ⟨t, rfl⟩ := h'
  have hle := (findEnd_le hn).2
  have := findEnd_prefix hn (t := r.take n ++ t) (List.prefix_append _ _)
  simp only [rolledUp, Option.bind_some, List.append_assoc, List.drop_left, this, Option.map_some]
  rw [← List.append_assoc, List.take_left']
  simp; omega

theorem position_prefix {k : Text} (hk : pre <+: k) : position pre delimiter k <+: k := by
  unfold position
  cases h : rolledUp pre delimiter k with
  | none => simp
  | some p => simpa using (rolledUp_spec hk h).1

/-- Keys in order have their places in order. -/
theorem position_mono {a b : Text} (ha : pre <+: a) (hb : pre <+: b) (h : a < b) :
    position pre delimiter a ≤ position pre delimiter b := by
  refine List.not_lt.mp fun hlt => ?_
  have h1 : position pre delimiter b < a := Std.lt_of_lt_of_le hlt (le_of_prefix (position_prefix ha))
  cases hr : rolledUp pre delimiter b with
  | none =>
    simp only [position, hr, Option.getD_none] at h1
    exact Std.lt_irrefl (Std.lt_trans h h1)
  | some p =>
    have hp : position pre delimiter b = p := by simp [position, hr]
    obtain ⟨h2, h3⟩ := rolledUp_spec hb hr
    rw [hp] at h1 hlt
    have h4 := h3 a (prefix_between (Std.le_of_lt h1) (Std.le_of_lt h) h2)
    simp only [position, h4, Option.getD_some] at hlt
    exact Std.lt_irrefl hlt

/-- Keys in the same place roll up into the same prefix, or are the same key. -/
theorem position_eq {a b : Text} (ha : pre <+: a) (hb : pre <+: b)
    (h : position pre delimiter a = position pre delimiter b) :
    rolledUp pre delimiter a = rolledUp pre delimiter b ∧
      (rolledUp pre delimiter a = none → a = b) := by
  cases h1 : rolledUp pre delimiter a with
  | some p =>
    have : position pre delimiter a = p := by simp [position, h1]
    exact ⟨((rolledUp_spec ha h1).2 b (this ▸ h ▸ position_prefix hb)).symm, by simp⟩
  | none =>
    cases h2 : rolledUp pre delimiter b with
    | some p =>
      have : position pre delimiter b = p := by simp [position, h2]
      have := (rolledUp_spec hb h2).2 a (this ▸ h ▸ position_prefix ha)
      simp [h1] at this
    | none => simpa [position, h1, h2] using h

/-! ## Without a limit -/

def entry (pre : Text) (delimiter : Option Text) (key : Text) : Text × Bool :=
  (position pre delimiter key, (rolledUp pre delimiter key).isSome)

def isAfter (after : Option Text) (e : Text × Bool) : Bool := !after.any fun a => decide (e.1 ≤ a)

/-- `loop`, if any number of entries fits. -/
def collect (pre : Text) (delimiter after : Option Text) : List Text → Option Text → List (Text × Bool)
  | [], _ => []
  | key :: keys, last =>
    if !pre.isPrefixOf key then [] else
    let cp := rolledUp pre delimiter key
    if after.any (fun a => decide (cp.getD key ≤ a)) || (cp.isSome && cp == last) then
      collect pre delimiter after keys last
    else (cp.getD key, cp.isSome) :: collect pre delimiter after keys (if cp.isSome then cp else last)

theorem loop_collect (after : Option Text) (keys : List Text) (n : Nat) (last marker : Option Text) :
    let c := collect pre delimiter after keys last
    loop pre delimiter after keys n last marker = ⟨c.take n, decide (n < c.length),
      if n < c.length then ((c.take n).getLast?.map (·.1)).or marker else none⟩ := by
  induction keys generalizing n last marker with
  | nil => simp [loop, collect]
  | cons key keys ih =>
    unfold loop collect
    split
    · simp
    simp only
    split
    · exact ih n last marker
    · cases n with
      | zero => simp
      | succ n =>
        simp only [ih, List.take_succ_cons, List.length_cons, Nat.add_lt_add_iff_right,
          List.getLast?_cons]
        congr 1
        by_cases hn : n < (collect pre delimiter after keys
            (if (rolledUp pre delimiter key).isSome then rolledUp pre delimiter key else last)).length
        · simp only [hn, ↓reduceIte]
          cases (List.take n _).getLast? <;> simp
        · simp only [hn, ↓reduceIte]

/-- What is listed of the keys: each that is there, or its common prefix. -/
def Listed (pre : Text) (delimiter after : Option Text) (keys : List Text) (e : Text × Bool) : Prop :=
  ∃ key ∈ keys, pre <+: key ∧ entry pre delimiter key = e ∧ isAfter after e = true

theorem collect_spec {after : Option Text} {keys : List Text} {last : Option Text}
    (hs : keys.Pairwise (· < ·)) (hpre : ∀ k ∈ keys, pre ≤ k)
    (hlast : ∀ L, last = some L → ∀ k ∈ keys, pre <+: k → L ≤ position pre delimiter k) :
    (collect pre delimiter after keys last).Pairwise (fun a b => a.1 < b.1) ∧
      ∀ e, e ∈ collect pre delimiter after keys last ↔
        Listed pre delimiter after keys e ∧ ¬ (e.2 = true ∧ last = some e.1) := by
  induction keys generalizing last with
  | nil => simp [collect, Listed]
  | cons key keys ih =>
    obtain ⟨hs1, hs2⟩ := List.pairwise_cons.mp hs
    unfold collect
    split
    · -- No key after this one starts with `pre` either.
      rename_i hp
      have hp : ¬ pre <+: key := fun h => by simp [List.isPrefixOf_iff_prefix.mpr h] at hp
      refine ⟨.nil, fun e => ⟨by simp, fun ⟨⟨k, hk, hk', _⟩, _⟩ => ?_⟩⟩
      rcases List.mem_cons.mp hk with rfl | hk
      · exact absurd hk' hp
      · exact absurd (prefix_between (hpre key (by simp)) (Std.le_of_lt (hs1 k hk)) hk') hp
    rename_i hp
    have hp : pre <+: key := List.isPrefixOf_iff_prefix.mp (by simpa using hp)
    have hpre' : ∀ k ∈ keys, pre ≤ k := fun k hk => hpre k (by simp [hk])
    have hentry : ((rolledUp pre delimiter key).getD key, (rolledUp pre delimiter key).isSome) =
      entry pre delimiter key := rfl
    simp only
    split
    · -- Skipped.
      rename_i hskip
      obtain ⟨h1, h2⟩ := ih hs2 hpre' fun L hL k hk => hlast L hL k (by simp [hk])
      refine ⟨h1, fun e => ⟨fun he => ?_, fun ⟨⟨k, hk, hk', he, ha⟩, hn⟩ => (h2 e).mpr ?_⟩⟩
      · obtain ⟨⟨k, hk, h⟩, hn⟩ := (h2 e).mp he
        exact ⟨⟨k, by simp [hk], h⟩, hn⟩
      · refine ⟨⟨k, ?_, hk', he, ha⟩, hn⟩
        refine (List.mem_cons.mp hk).resolve_left fun heq => ?_
        subst heq; subst he
        rcases Bool.or_eq_true _ _ |>.mp hskip with h | h
        · have : isAfter after (entry pre delimiter k) = false := congrArg (!·) h
          rw [this] at ha; cases ha
        · simp only [Bool.and_eq_true, beq_iff_eq] at h
          refine hn ⟨h.1, ?_⟩
          rw [← h.2]
          obtain ⟨p, hp⟩ := Option.isSome_iff_exists.mp h.1
          simp [entry, position, hp]
    · rename_i hskip
      simp only [Bool.or_eq_true, not_or, Bool.not_eq_true] at hskip
      obtain ⟨hafter, hnew⟩ := hskip
      have hmono : ∀ k ∈ keys, pre <+: k → position pre delimiter key ≤ position pre delimiter k :=
        fun k hk hk' => position_mono hp hk' (hs1 k hk)
      have hself : ¬ ((rolledUp pre delimiter key).isSome = true ∧
          last = some (position pre delimiter key)) := fun ⟨h1, h2⟩ => by
        obtain ⟨p, hp⟩ := Option.isSome_iff_exists.mp h1
        simp [hp, h2, position] at hnew
      obtain ⟨h1, h2⟩ := ih (last := if (rolledUp pre delimiter key).isSome then
          rolledUp pre delimiter key else last) hs2 hpre' (by
        intro L hL k hk hk'
        split at hL
        · have : position pre delimiter key = L := by simp [position, hL]
          exact this ▸ hmono k hk hk'
        · exact hlast L hL k (by simp [hk]) hk')
      -- What comes later is in another place.
      have hlt : ∀ e ∈ collect pre delimiter after keys (if (rolledUp pre delimiter key).isSome then
          rolledUp pre delimiter key else last), position pre delimiter key < e.1 := by
        intro e he
        obtain ⟨⟨k, hk, hk', he, _⟩, hn⟩ := (h2 e).mp he
        subst he
        refine Std.lt_of_le_of_ne (hmono k hk hk') fun heq => ?_
        obtain ⟨h3, h4⟩ := position_eq hp hk' heq
        cases hr : rolledUp pre delimiter key with
        | none => exact Std.lt_irrefl (h4 hr ▸ hs1 k hk)
        | some p =>
          refine hn ⟨by simp [entry, ← h3, hr], ?_⟩
          simp [entry, position, ← h3, hr]
      rw [hentry]
      refine ⟨List.pairwise_cons.mpr ⟨hlt, h1⟩, fun e => ⟨fun he => ?_, fun ⟨⟨k, hk, hk', he, ha⟩, hn⟩ => ?_⟩⟩
      · rcases List.mem_cons.mp he with rfl | he
        · exact ⟨⟨key, by simp, hp, rfl, congrArg (!·) hafter⟩,
            hself⟩
        · have hlt := hlt e he
          obtain ⟨⟨k, hk, hk', he', ha⟩, _⟩ := (h2 e).mp he
          refine ⟨⟨k, by simp [hk], hk', he', ha⟩, fun ⟨_, h⟩ => ?_⟩
          exact Std.lt_irrefl (Std.lt_of_le_of_lt (hlast _ h key (by simp) hp) hlt)
      · by_cases heq : e = entry pre delimiter key
        · simp [heq]
        refine List.mem_cons_of_mem _ ((h2 e).mpr ⟨⟨k, ?_, hk', he, ha⟩, fun ⟨h3, h4⟩ => ?_⟩)
        · exact (List.mem_cons.mp hk).resolve_left fun h => heq (by rw [← he, h])
        · split at h4
          · rename_i hsome
            exact heq (Prod.ext (by simp [entry, position, h4]) (by simp [entry, hsome, h3]))
          · exact hn ⟨h3, h4⟩

/-! ## The listing -/

/-- All that is listed. -/
def full (index : List Text) (pre : Text) (delimiter : Option Text) : List (Text × Bool) :=
  collect pre delimiter none (index.dropWhile fun k => decide (k < pre)) none

theorem dropWhile_sorted {index : List Text} {start : Text} (hs : index.Pairwise (· < ·)) :
    (index.dropWhile fun k => decide (k < start)).Pairwise (· < ·) ∧
      ∀ k, k ∈ index.dropWhile (fun k => decide (k < start)) ↔ k ∈ index ∧ start ≤ k := by
  refine ⟨hs.sublist (List.dropWhile_sublist _), fun k => ?_⟩
  induction index with
  | nil => simp
  | cons x index ih =>
    obtain ⟨h1, h2⟩ := List.pairwise_cons.mp hs
    rw [List.dropWhile_cons]
    split
    · rename_i hx
      have hx : x < start := by simpa using hx
      rw [ih h2]
      refine ⟨fun ⟨h, h'⟩ => ⟨by simp [h], h'⟩, fun ⟨h, h'⟩ => ⟨?_, h'⟩⟩
      exact (List.mem_cons.mp h).resolve_left fun e => List.not_lt.mpr h' (e ▸ hx)
    · rename_i hx
      have hx : start ≤ x := List.not_lt.mp (by simpa using hx)
      refine ⟨fun h => ⟨h, ?_⟩, fun h => h.1⟩
      rcases List.mem_cons.mp h with rfl | h
      · exact hx
      · exact Std.le_trans hx (Std.le_of_lt (h1 k h))

theorem collect_from {index : List Text} {after : Option Text} {start : Text}
    (hs : index.Pairwise (· < ·)) (h1 : pre ≤ start)
    (h2 : ∀ k, pre <+: k → k < start → isAfter after (entry pre delimiter k) = false) :
    let c := collect pre delimiter after (index.dropWhile fun k => decide (k < start)) none
    c.Pairwise (fun a b => a.1 < b.1) ∧ ∀ e, e ∈ c ↔ Listed pre delimiter after index e := by
  obtain ⟨hs', hm⟩ := dropWhile_sorted (start := start) hs
  obtain ⟨h3, h4⟩ := collect_spec (delimiter := delimiter) (after := after) (last := none) hs'
    (fun k hk => Std.le_trans h1 ((hm k).mp hk).2) (by simp)
  refine ⟨h3, fun e => (h4 e).trans ⟨fun ⟨⟨k, hk, h⟩, _⟩ => ⟨k, ((hm k).mp hk).1, h⟩, ?_⟩⟩
  rintro ⟨k, hk, hk', rfl, ha⟩
  refine ⟨⟨k, (hm k).mpr ⟨hk, List.not_lt.mp fun hlt => ?_⟩, hk', rfl, ha⟩, by simp⟩
  rw [h2 k hk' hlt] at ha; cases ha

/-- **What is listed is in order, and is each key that starts with the prefix, or
the common prefix that it rolls up into, once.** -/
theorem full_spec {index : List Text} (hs : index.Pairwise (· < ·)) :
    (full index pre delimiter).Pairwise (fun a b => a.1 < b.1) ∧
      ∀ e, e ∈ full index pre delimiter ↔ ∃ key ∈ index, pre <+: key ∧ entry pre delimiter key = e := by
  obtain ⟨h1, h2⟩ := collect_from (pre := pre) (delimiter := delimiter) (after := none) hs
    (Std.le_refl pre) fun k hk hlt => absurd (Std.lt_of_le_of_lt (le_of_prefix hk) hlt) Std.lt_irrefl
  exact ⟨h1, fun e => (h2 e).trans (by simp [Listed, isAfter])⟩

theorem sorted_ext {a b : List (Text × Bool)} (ha : a.Pairwise (fun a b => a.1 < b.1))
    (hb : b.Pairwise (fun a b => a.1 < b.1)) (h : ∀ e, e ∈ a ↔ e ∈ b) : a = b := by
  have hn {l : List (Text × Bool)} (hl : l.Pairwise (fun a b => a.1 < b.1)) : l.Nodup :=
    List.Pairwise.imp (S := (· ≠ ·)) (fun {a b} (h : a.1 < b.1) (e : a = b) => by
      subst e; exact Std.lt_irrefl h) hl
  refine ((List.perm_ext_iff_of_nodup (hn ha) (hn hb)).mpr h).eq_of_pairwise ?_ ha hb
  exact fun _ _ _ _ h1 h2 => absurd (Std.lt_trans h1 h2) Std.lt_irrefl

/-- **A page has the first entries after the marker**, and says whether there are
more, and where to go on. -/
theorem page_spec {index : List Text} {after : Option Text} {max : Nat}
    (hs : index.Pairwise (· < ·)) (hmax : 0 < max) :
    let rest := (full index pre delimiter).filter (isAfter after)
    page index pre delimiter after max = ⟨rest.take max, decide (max < rest.length),
      if max < rest.length then (rest.take max).getLast?.map (·.1) else none⟩ := by
  obtain ⟨hf1, hf2⟩ := full_spec (pre := pre) (delimiter := delimiter) hs
  have key (start : Text) (h1 : pre ≤ start) (h2 : ∀ k, pre <+: k → k < start →
      isAfter after (entry pre delimiter k) = false) :
      collect pre delimiter after (index.dropWhile fun k => decide (k < start)) none =
        (full index pre delimiter).filter (isAfter after) := by
    obtain ⟨h3, h4⟩ := collect_from hs h1 h2
    refine sorted_ext h3 (hf1.sublist List.filter_sublist) fun e => ?_
    rw [h4 e, List.mem_filter, hf2 e]
    exact ⟨fun ⟨k, h, h', h'', ha⟩ => ⟨⟨k, h, h', h''⟩, ha⟩,
      fun ⟨⟨k, h, h', h''⟩, ha⟩ => ⟨k, h, h', h'', ha⟩⟩
  have hprefix (k : Text) (hk : pre <+: k) (hlt : k < pre) :
      isAfter after (entry pre delimiter k) = false :=
    absurd (Std.lt_of_le_of_lt (le_of_prefix hk) hlt) Std.lt_irrefl
  unfold page
  rw [ite_eq_right (by omega)]
  simp only
  rw [loop_collect, key]
  · simp
  · split
    · exact Std.le_refl _
    · split
      · exact Std.le_refl _
      · rename_i h; exact (Std.le_total (a := pre)).resolve_right h
  · intro k hk hlt
    split at hlt
    · exact hprefix k hk hlt
    · split at hlt
      · exact hprefix k hk hlt
      · have := Std.le_trans (le_of_prefix (position_prefix (delimiter := delimiter) hk))
          (Std.le_of_lt hlt)
        simp [isAfter, entry, this]

/-- What a client gets that asks for page after page, up to `fuel` of them. -/
def pages (index : List Text) (pre : Text) (delimiter : Option Text) (max : Nat) :
    Nat → Option Text → List (Text × Bool)
  | 0, _ => []
  | fuel + 1, after =>
    let p := page index pre delimiter after max
    p.entries ++ match p.next with
      | none => []
      | some a => pages index pre delimiter max fuel (some a)

theorem filter_drop {l : List (Text × Bool)} (h : l.Pairwise (fun a b => a.1 < b.1)) {n : Nat}
    {e : Text × Bool} (he : (l.take n).getLast? = some e) : l.filter (isAfter (some e.1)) = l.drop n := by
  obtain ⟨t, ht⟩ := List.getLast?_eq_some_iff.mp he
  have hl : l = t ++ e :: l.drop n := by
    conv => lhs; rw [← List.take_append_drop n l, ht]
    simp
  generalize l.drop n = r at hl
  subst hl
  obtain ⟨_, h2, h3⟩ := List.pairwise_append.mp h
  have h4 := (List.pairwise_cons.mp h2).1
  rw [List.filter_append, List.filter_cons_of_neg (by simp [isAfter, Std.le_refl])]
  rw [List.filter_eq_nil_iff.mpr, List.filter_eq_self.mpr]
  · simp
  · intro a ha
    simpa [isAfter] using List.not_le.mpr (h4 a ha)
  · intro a ha
    simp [isAfter, Std.le_of_lt (h3 a ha e (by simp))]

/-- **Page after page lists all, each entry once**, however many fit on a page. -/
theorem pages_full {index : List Text} {max fuel : Nat} (hs : index.Pairwise (· < ·)) (hmax : 0 < max)
    (hfuel : (full index pre delimiter).length < fuel) :
    pages index pre delimiter max fuel none = full index pre delimiter := by
  have hf := (full_spec (pre := pre) (delimiter := delimiter) hs).1
  suffices ∀ after, ((full index pre delimiter).filter (isAfter after)).length < fuel →
      pages index pre delimiter max fuel after = (full index pre delimiter).filter (isAfter after) by
    have hall : (full index pre delimiter).filter (isAfter none) = full index pre delimiter :=
      List.filter_eq_self.mpr fun _ _ => rfl
    have h := this none
    rw [hall] at h
    exact h hfuel
  clear hfuel
  induction fuel with
  | zero => intro _ h; omega
  | succ fuel ih =>
    intro after hlen
    unfold pages
    simp only [page_spec hs hmax]
    generalize hr : (full index pre delimiter).filter (isAfter after) = rest at *
    split
    · rename_i hnext
      split at hnext
      · rename_i hlt
        have h := congrArg List.length (List.getLast?_eq_none_iff.mp (Option.map_eq_none_iff.mp hnext))
        rw [List.length_take, List.length_nil] at h
        omega
      · rw [List.append_nil]; exact List.take_of_length_le (by omega)
    · rename_i a hnext
      split at hnext
      · rename_i hlt
        obtain ⟨e, he, rfl⟩ := Option.map_eq_some_iff.mp hnext
        have hsort : rest.Pairwise (fun a b => a.1 < b.1) := hr ▸ hf.sublist List.filter_sublist
        have hdrop := filter_drop hsort he
        have hmem : e ∈ rest := List.mem_of_mem_take (List.mem_of_getLast? he)
        -- What is after `e` is after the marker before.
        have hsame : (full index pre delimiter).filter (isAfter (some e.1)) = rest.drop max := by
          rw [← hdrop, ← hr, List.filter_filter]
          refine List.filter_congr fun x _ => ?_
          cases after with
          | none => simp [isAfter]
          | some a =>
            rw [← hr, List.mem_filter] at hmem
            have ha : ¬ e.1 ≤ a := by simpa [isAfter] using hmem.2
            simp only [isAfter, Option.any_some]
            by_cases hx : x.1 ≤ e.1
            · simp [hx]
            · have : ¬ x.1 ≤ a := fun h =>
                ha (Std.le_trans ((Std.le_total (a := x.1)).resolve_left hx) h)
              simp [hx, this]
        rw [ih (some e.1) (by rw [hsame]; simp; omega), hsame, List.take_append_drop]
      · simp at hnext

/-! ## Ranges -/

/-- `u64::from_str`. -/
def parseU64 (s : Text) : Option Nat :=
  let digits := match s with
    | '+' :: rest => rest
    | _ => s
  if digits = [] || digits.any (!·.isDigit) then none else
  let n := digits.foldl (fun n c => 10 * n + (c.toNat - '0'.toNat)) 0
  if n < 2 ^ 64 then some n else none

/-- `parse_range`: the first and the last byte. -/
def parseRange (value : Text) (size : Nat) : Option (Nat × Nat) :=
  (PolicyText.stripPrefix "bytes=".toList value).bind fun spec =>
    if ',' ∈ spec then none else
    (Grants.splitOnce '-' spec).bind fun (a, b) =>
      let range :=
        if a = [] then (parseU64 b).bind fun n => if size = 0 then none else some (size - n, size - 1)
        else (parseU64 a).bind fun start =>
          if b = [] then if size = 0 then none else some (start, size - 1)
          else (parseU64 b).bind fun e => if size = 0 then none else some (start, min e (size - 1))
      range.filter fun (start, e) => decide (start ≤ e) && decide (start < size)

/-- **A range is within the object, and not empty.** -/
theorem parseRange_within {value : Text} {size a b : Nat} (h : parseRange value size = some (a, b)) :
    a ≤ b ∧ b < size := by
  obtain ⟨spec, _, h⟩ := Option.bind_eq_some_iff.mp h
  split at h
  · simp at h
  obtain ⟨⟨x, y⟩, _, h⟩ := Option.bind_eq_some_iff.mp h
  simp only [Option.filter_eq_some_iff, Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨h, h1, h2⟩ := h
  refine ⟨h1, ?_⟩
  split at h
  · obtain ⟨_, _, h⟩ := Option.bind_eq_some_iff.mp h
    split at h <;> simp at h; omega
  · obtain ⟨_, _, h⟩ := Option.bind_eq_some_iff.mp h
    split at h
    · split at h <;> simp at h; omega
    · obtain ⟨_, _, h⟩ := Option.bind_eq_some_iff.mp h
      split at h <;> simp at h; omega

end Ownlab.Listing
