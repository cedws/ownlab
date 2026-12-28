/-!
# A VM's user-data

`combine` in `ownlab-daemon/src/cloudinit.rs`: the user's own user-data and what ownlab
sets up, as one MIME document. Characters stand for bytes.
-/

namespace Ownlab.CloudInit

abbrev Text := List Char

/-- `str::contains`. -/
def has (b : Text) : Text → Bool
  | [] => b.isPrefixOf []
  | c :: s => b.isPrefixOf (c :: s) || has b s

/-- Pieces between what `p` is true of. -/
def split (p : α → Bool) : List α → List (List α)
  | [] => [[]]
  | c :: s => if p c then [] :: split p s else
    match split p s with
    | [] => [[c]]
    | l :: ls => (c :: l) :: ls

def lines : Text → List Text := split (· == '\n')

/-! ## Base64 -/

def alphabet : Text := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toList

def digit (n : Nat) : Char := alphabet.getD n 'A'
def value (c : Char) : Nat := alphabet.idxOf c

def encode : Text → Text
  | a :: b :: c :: s =>
    let (a, b, c) := (a.toNat, b.toNat, c.toNat)
    digit (a / 4) :: digit (a % 4 * 16 + b / 16) :: digit (b % 16 * 4 + c / 64) :: digit (c % 64)
      :: encode s
  | [a, b] =>
    let (a, b) := (a.toNat, b.toNat)
    [digit (a / 4), digit (a % 4 * 16 + b / 16), digit (b % 16 * 4), '=']
  | [a] => [digit (a.toNat / 4), digit (a.toNat % 4 * 16), '=', '=']
  | [] => []

def decode : Text → Text
  | p :: q :: r :: s :: rest =>
    let first := Char.ofNat (value p * 4 + value q / 16)
    let second := Char.ofNat (value q % 16 * 16 + value r / 4)
    if r = '=' then [first] else if s = '=' then [first, second] else
      first :: second :: Char.ofNat (value r % 4 * 64 + value s) :: decode rest
  | _ => []

/-! ## The document -/

/-- The boundary, longer until the user's data doesn't have it. -/
def fresh (user : Text) : Nat → Text → Text
  | 0, b => b
  | n + 1, b => if has b user then fresh user n (b ++ ['=']) else b

def boundary (user : Text) : Text := fresh user (user.length + 1) "==ownlab-user-data==".toList

def lower (c : Char) : Char := if 'A' ≤ c ∧ c ≤ 'Z' then Char.ofNat (c.toNat + 32) else c

/-- `is_mime`. -/
def isMime (user : Text) : Bool :=
  has "mime-version:".toList ((user.take 4096).map lower) &&
    (user.dropWhile fun c => c == ' ' || c == '\n' || c == '\r' || c == '\t').head? != some '#'

inductive Name where | user | ownlab

def Name.text : Name → Text
  | .user => "user-data".toList
  | .ownlab => "ownlab.cfg".toList

def headers (n : Name) : Text :=
  "Content-Type: text/plain; charset=\"utf-8\"\nMIME-Version: 1.0\nContent-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=\"".toList
    ++ n.text ++ "\"\n".toList

def part (n : Name) (data : Text) : Text := headers n ++ '\n' :: encode data

def userPart (user : Text) : Text := if isMime user then user else part .user user

def start (b : Text) : Text :=
  "Content-Type: multipart/mixed; boundary=\"".toList ++ b ++ "\"\nMIME-Version: 1.0\n".toList

def combine (user ownlab : Text) : Text :=
  let b := boundary user
  start b ++ '\n' :: ("--".toList ++ b) ++ '\n' :: userPart user ++ '\n' :: ("--".toList ++ b)
    ++ '\n' :: part .ownlab ownlab ++ '\n' :: ("--".toList ++ b ++ "--".toList) ++ ['\n']

/-! ## Reading it -/

/-- A line that ends a part. -/
def delimits (b line : Text) : Bool := line == "--".toList ++ b || line == "--".toList ++ b ++ "--".toList

/-- The document's parts, as lines, after what is before the first and before what is
after the last. -/
def parts (b doc : Text) : List (List Text) := ((split (delimits b) (lines doc)).drop 1).dropLast

/-- What is after the first empty line. -/
def body : List Text → List Text
  | [] => []
  | l :: ls => if l = [] then ls else body ls

/-- What a part of ownlab's own making has in it. -/
def content (p : List Text) : Text := decode (body p).flatten

/-! ## Proofs -/

theorem split_ne_nil (p : α → Bool) (s : List α) : split p s ≠ [] := by
  cases s with
  | nil => simp [split]
  | cons c s => unfold split; split <;> (try split) <;> simp

theorem split_append (p : α → Bool) (a b : List α) (d : α) (h : p d = true) :
    split p (a ++ d :: b) = split p a ++ split p b := by
  induction a with
  | nil => simp [split, h]
  | cons c a ih =>
    simp only [List.cons_append, split, ih]
    split
    · simp
    · cases hs : split p a with
      | nil => exact absurd hs (split_ne_nil p a)
      | cons l ls => simp

theorem split_none (p : α → Bool) (a : List α) (h : ∀ x ∈ a, p x = false) : split p a = [a] := by
  induction a with
  | nil => simp [split]
  | cons c a ih =>
    rw [split, ih fun x hx => h x (by simp [hx])]
    simp [h c (by simp)]

theorem has_append (b x y : Text) : has b (x ++ (b ++ y)) = true := by
  induction x with
  | nil =>
    cases h : b ++ y with
    | nil => simp_all [has]
    | cons c s =>
      have : b.isPrefixOf (c :: s) = true := by rw [← h]; simp
      simp [has, this]
  | cons c x ih => simp [has, ih]

theorem has_length {b s : Text} (h : has b s = true) : b.length ≤ s.length := by
  induction s with
  | nil => simp [has] at h; simp [h]
  | cons c s ih =>
    simp only [has, Bool.or_eq_true, List.isPrefixOf_iff_prefix] at h
    rcases h with h | h
    · exact h.length_le
    · have := ih h; simp; omega

/-- A line is somewhere in the text. -/
theorem line_within {s l : Text} (h : l ∈ lines s) : ∃ x y, s = x ++ (l ++ y) := by
  unfold lines at h
  suffices H : ∀ s : Text, (∃ y, s = (split (· == '\n') s).head (split_ne_nil _ _) ++ y) ∧
      ∀ l ∈ split (· == '\n') s, ∃ x y, s = x ++ (l ++ y) from (H s).2 l h
  clear h
  intro s
  induction s with
  | nil => simp [split]
  | cons c s ih =>
    obtain ⟨⟨y, hy⟩, hl⟩ := ih
    by_cases hc : (c == '\n') = true
    · simp only [split, hc, ite_true]
      refine ⟨⟨c :: s, rfl⟩, fun l hm => ?_⟩
      rcases List.mem_cons.mp hm with rfl | hm
      · exact ⟨[], c :: s, rfl⟩
      · obtain ⟨x, z, hz⟩ := hl l hm
        exact ⟨c :: x, z, by rw [List.cons_append, ← hz]⟩
    · cases hs : split (· == '\n') s with
      | nil => exact absurd hs (split_ne_nil _ _)
      | cons k ks =>
        simp only [split, hc, hs, Bool.false_eq_true, ite_false]
        simp only [hs, List.head_cons] at hy
        refine ⟨⟨y, by simp [← hy]⟩, fun l hm => ?_⟩
        rcases List.mem_cons.mp hm with rfl | hm
        · exact ⟨[], y, by simp [← hy]⟩
        · obtain ⟨x, z, hz⟩ := hl l (by simp [hs, hm])
          exact ⟨c :: x, z, by rw [List.cons_append, ← hz]⟩

theorem fresh_spec (user : Text) (n : Nat) (b : Text) (h : user.length < b.length + n) :
    has (fresh user n b) user = false ∧ ∃ e, fresh user n b = b ++ e := by
  induction n generalizing b with
  | zero =>
    refine ⟨?_, [], by simp [fresh]⟩
    cases hh : has b user with
    | false => simp [fresh, hh]
    | true => have := has_length hh; omega
  | succ n ih =>
    unfold fresh
    split
    · obtain ⟨h1, e, he⟩ := ih (b ++ ['=']) (by simp; omega)
      exact ⟨h1, '=' :: e, by simp [he]⟩
    · exact ⟨by simp_all, [], by simp⟩

theorem boundary_spec (user : Text) : has (boundary user) user = false ∧
    ∃ e, boundary user = "==ownlab-user-data==".toList ++ e :=
  fresh_spec user _ _ (by simp; omega)

theorem digit_mem (n : Nat) : digit n ∈ alphabet := by
  unfold digit
  by_cases h : n < alphabet.length
  · simp [List.getD, List.getElem?_eq_getElem h]
  · rw [List.getD, List.getElem?_eq_none (by omega)]; decide

theorem encode_chars (s : Text) : ∀ c ∈ encode s, c ∈ alphabet ∨ c = '=' := by
  fun_induction encode s with
  | case1 a b c s _ _ _ h ih => grind [digit_mem]
  | case2 => grind [digit_mem]
  | case3 => grind [digit_mem]
  | case4 => simp

theorem value_digit : ∀ n < 64, value (digit n) = n := by decide

theorem digit_ne (n : Nat) : digit n ≠ '=' := fun h => absurd (h ▸ digit_mem n) (by decide)

theorem decode_encode (s : Text) (h : ∀ c ∈ s, c.toNat < 256) : decode (encode s) = s := by
  match s with
  | [] => simp [encode, decode]
  | [a] =>
    have ha := h a (by simp)
    simp only [encode, decode, ite_true]
    rw [value_digit _ (by omega), value_digit _ (by omega)]
    have : a.toNat / 4 * 4 + a.toNat % 4 * 16 / 16 = a.toNat := by omega
    rw [this, Char.ofNat_toNat]
  | [a, b] =>
    have ha := h a (by simp)
    have hb := h b (by simp)
    simp only [encode, decode, ite_true, digit_ne, ite_false]
    rw [value_digit _ (by omega), value_digit _ (by omega), value_digit _ (by omega)]
    have h1 : a.toNat / 4 * 4 + (a.toNat % 4 * 16 + b.toNat / 16) / 16 = a.toNat := by omega
    have h2 : (a.toNat % 4 * 16 + b.toNat / 16) % 16 * 16 + b.toNat % 16 * 4 / 4 = b.toNat := by omega
    rw [h1, h2, Char.ofNat_toNat, Char.ofNat_toNat]
  | a :: b :: c :: s =>
    have ha := h a (by simp)
    have hb := h b (by simp)
    have hc := h c (by simp)
    simp only [encode, decode, digit_ne, ite_false]
    rw [value_digit _ (by omega), value_digit _ (by omega), value_digit _ (by omega),
      value_digit _ (by omega), decode_encode s fun x hx => h x (by simp [hx])]
    have h1 : a.toNat / 4 * 4 + (a.toNat % 4 * 16 + b.toNat / 16) / 16 = a.toNat := by omega
    have h2 : (a.toNat % 4 * 16 + b.toNat / 16) % 16 * 16 + (b.toNat % 16 * 4 + c.toNat / 64) / 4
        = b.toNat := by omega
    have h3 : (b.toNat % 16 * 4 + c.toNat / 64) % 4 * 64 + c.toNat % 64 = c.toNat := by omega
    rw [h1, h2, h3, Char.ofNat_toNat, Char.ofNat_toNat, Char.ofNat_toNat]

theorem lines_part (n : Name) (data : Text) :
    lines (part n data) = lines (headers n) ++ [encode data] := by
  unfold part lines
  rw [split_append _ _ _ _ (by decide), split_none _ (encode data)]
  intro c hc
  rcases encode_chars data c hc with h | h
  · cases hn : c == '\n' with
    | false => rfl
    | true => exact absurd ((beq_iff_eq.mp hn) ▸ h) (by decide)
  · subst h; decide

set_option maxRecDepth 4000 in
theorem headers_plain (n : Name) : ∀ l ∈ lines (headers n), l.head? ≠ some '-' := by
  cases n <;> decide

theorem delimits_head {b l : Text} (h : delimits b l = true) : l.head? = some '-' := by
  simp only [delimits, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with rfl | rfl <;> rfl

/-- No line of a part that ownlab makes ends it. -/
theorem part_whole (b : Text) (n : Name) (data : Text) :
    ∀ l ∈ lines (part n data), delimits b l = false := by
  intro l hl
  cases hd : delimits b l with
  | false => rfl
  | true =>
    have hh := delimits_head hd
    rw [lines_part, List.mem_append, List.mem_singleton] at hl
    rcases hl with hl | rfl
    · exact absurd hh (headers_plain n l hl)
    · have := encode_chars data '-' (List.mem_of_mem_head? hh)
      exact absurd this (by decide)

theorem user_whole (user : Text) : ∀ l ∈ lines (userPart user), delimits (boundary user) l = false := by
  unfold userPart
  split
  · intro l hl
    cases hd : delimits (boundary user) l with
    | false => rfl
    | true =>
      obtain ⟨x, y, hxy⟩ := line_within hl
      have hb := (boundary_spec user).1
      simp only [delimits, Bool.or_eq_true, beq_iff_eq] at hd
      have : ∃ x y, user = x ++ (boundary user ++ y) := by
        rcases hd with hd | hd
        · exact ⟨x ++ "--".toList, y, by rw [hd] at hxy; simpa using hxy⟩
        · exact ⟨x ++ "--".toList, "--".toList ++ y, by rw [hd] at hxy; simpa using hxy⟩
      obtain ⟨x, y, h⟩ := this
      have := has_append (boundary user) x y
      rw [← h, hb] at this
      exact absurd this (by simp)
  · exact part_whole _ _ _

theorem fresh_line (user : Text) (n : Nat) (b : Text) (h : '\n' ∉ b) : '\n' ∉ fresh user n b := by
  induction n generalizing b with
  | zero => simpa [fresh]
  | succ n ih =>
    unfold fresh
    split
    · exact ih _ (by simp [h])
    · exact h

theorem start_whole (user : Text) :
    ∀ l ∈ lines (start (boundary user)), delimits (boundary user) l = false := by
  have hn : '\n' ∉ boundary user := fresh_line user _ _ (by decide)
  have : start (boundary user) =
      ("Content-Type: multipart/mixed; boundary=\"".toList ++ boundary user ++ ['"']) ++
        '\n' :: "MIME-Version: 1.0\n".toList := by simp [start]
  intro l hl
  cases hd : delimits (boundary user) l with
  | false => rfl
  | true =>
    have hh := delimits_head hd
    rw [this, lines, split_append _ _ _ _ (by decide), split_none, List.mem_append,
      List.mem_singleton] at hl
    · rcases hl with rfl | hl
      · exact absurd hh (by simp)
      · exact absurd hh ((by decide : ∀ l ∈ split (· == '\n') "MIME-Version: 1.0\n".toList,
          l.head? ≠ some '-') l hl)
    · intro c hc
      simp only [List.mem_append] at hc
      cases hcn : c == '\n' with
      | false => rfl
      | true =>
        have hcn := beq_iff_eq.mp hcn
        subst hcn
        rcases hc with (hc | hc) | hc
        · exact absurd hc (by decide)
        · exact absurd hc hn
        · exact absurd hc (by decide)

/-- **The document has two parts: the user's and ownlab's**, whatever is in them. -/
theorem parts_combine (user ownlab : Text) :
    parts (boundary user) (combine user ownlab) =
      [lines (userPart user), lines (part .ownlab ownlab)] := by
  have hn : '\n' ∉ boundary user := fresh_line user _ _ (by decide)
  have line (e : Text) (he : '\n' ∉ e) :
      split (· == '\n') ("--".toList ++ boundary user ++ e) = ["--".toList ++ boundary user ++ e] := by
    refine split_none _ _ fun c hc => ?_
    cases hcn : c == '\n' with
    | false => rfl
    | true =>
      have hcn := beq_iff_eq.mp hcn
      subst hcn
      simp only [List.mem_append] at hc
      rcases hc with (hc | hc) | hc
      · exact absurd hc (by decide)
      · exact absurd hc hn
      · exact absurd hc he
  have l1 := line [] (by simp)
  rw [List.append_nil] at l1
  have l2 := line "--".toList (by decide)
  have d1 : delimits (boundary user) ("--".toList ++ boundary user) = true := by simp [delimits]
  have d2 : delimits (boundary user) ("--".toList ++ boundary user ++ "--".toList) = true := by
    simp [delimits]
  have h : lines (combine user ownlab) =
      lines (start (boundary user)) ++ ("--".toList ++ boundary user) :: (lines (userPart user) ++
        ("--".toList ++ boundary user) :: (lines (part .ownlab ownlab) ++
          ("--".toList ++ boundary user ++ "--".toList) :: [[]])) := by
    simp only [combine, lines, List.append_assoc, List.cons_append]
    rw [split_append _ _ _ _ (by decide), ← List.append_assoc "--".toList,
      split_append _ _ _ _ (by decide), split_append _ _ _ _ (by decide),
      ← List.append_assoc "--".toList (boundary user) ('\n' :: _),
      split_append _ _ _ _ (by decide), split_append _ _ _ _ (by decide),
      show "--".toList ++ (boundary user ++ ("--".toList ++ ['\n'])) =
        ("--".toList ++ boundary user ++ "--".toList) ++ '\n' :: [] by simp,
      split_append _ _ _ _ (by decide), l1, l2]
    simp [split]
  rw [parts, h, split_append _ _ _ _ d1, split_append _ _ _ _ d1, split_append _ _ _ _ d2,
    split_none _ _ (start_whole user), split_none _ _ (user_whole user),
    split_none _ _ (part_whole _ _ _), split_none _ _ (by simp [delimits])]
  simp

set_option maxRecDepth 4000 in
theorem content_part (n : Name) (data : Text) (h : ∀ c ∈ data, c.toNat < 256) :
    content (lines (part n data)) = data := by
  have hb : body (lines (headers n) ++ [encode data]) = [encode data] := by
    cases n <;> rfl
  rw [content, lines_part, hb]
  simp [decode_encode data h]

/-- **The user's data gets to cloud-init as it is**, byte for byte, **and so does
ownlab's.** -/
theorem both_kept (user ownlab : Text) (hu : ∀ c ∈ user, c.toNat < 256)
    (ho : ∀ c ∈ ownlab, c.toNat < 256) (hm : isMime user = false) :
    (parts (boundary user) (combine user ownlab)).map content = [user, ownlab] := by
  rw [parts_combine]
  simp [userPart, hm, content_part _ _ hu, content_part _ _ ho]

/-- **A MIME document of the user's is a part as it is.** -/
theorem mime_nested (user ownlab : Text) (hm : isMime user = true) :
    (parts (boundary user) (combine user ownlab)).head? = some (lines user) := by
  rw [parts_combine]
  simp [userPart, hm]

end Ownlab.CloudInit
