import Ownlab.PolicyText

/-!
# What S3 signatures cover (`ownlab-s3/src/sigv4.rs`, `lib.rs`)

A request is signed as one text, its canonical request. The theorem is that this
text determines what the request does. SHA-256 and HMAC aren't modelled: that a
signature is only made by who has the key, for one text, is assumed.
-/

namespace Ownlab.Sigv4

open PolicyText (Text split split_append split_plain split_cons isSpace)

abbrev Bytes := List UInt8

/-! ## Percent encoding -/

def hexUpper (n : Nat) : Char := if n < 10 then Char.ofNat (48 + n) else Char.ofNat (55 + n)

/-- `A-Z a-z 0-9 - _ . ~`. -/
def unreserved (b : UInt8) : Bool :=
  (48 ≤ b && b ≤ 57) || (65 ≤ b && b ≤ 90) || (97 ≤ b && b ≤ 122) || b == 45 || b == 95 ||
    b == 46 || b == 126

def encodeByte (b : UInt8) : Text :=
  if unreserved b then [Char.ofNat b.toNat] else ['%', hexUpper (b.toNat / 16), hexUpper (b.toNat % 16)]

/-- `aws_encode`. -/
def encode (s : Bytes) : Text := s.flatMap encodeByte

def pairText (p : Bytes × Bytes) : Text := encode p.1 ++ '=' :: encode p.2

/-- Join with a separator. -/
def joinWith (c : Char) : List Text → Text
  | [] => []
  | [a] => a
  | a :: as => a ++ c :: joinWith c as

/-! ## Requests -/

/-- What of a request matters here. -/
structure Request where
  method : Text
  /-- As it was sent. -/
  path : Text
  /-- Its parameters, decoded. -/
  query : List (Bytes × Bytes)
  /-- The values of a header, in order; `none` for one that isn't text. -/
  header : Text → List (Option Text)

/-- `canonical_header_value`: words with single spaces between. -/
def words : Text → List Text
  | [] => []
  | x :: xs =>
    if isSpace x then words xs
    else match xs with
      | [] => [[x]]
      | y :: _ => if isSpace y then [x] :: words xs
        else match words xs with
          | [] => [[x]]
          | w :: ws => (x :: w) :: ws

def headerValue (v : Text) : Text := joinWith ' ' (words v)

/-- The headers that say what a request does. -/
def isKey (name : Text) : Bool := name = "host".toList || "x-amz-".toList.isPrefixOf name

/-- What the signature covers of a header: `none` if it can't. -/
def covered (r : Request) (name : Text) : Option Text :=
  if 1 < (r.header name).length && isKey name then none
  else ((r.header name).mapM (Option.map headerValue)).map (joinWith ',')

def pairLe (a b : Text × Text) : Bool := decide (a.1 < b.1) || (a.1 == b.1 && decide (a.2 ≤ b.2))

/-- `canonical_query`. -/
def canonicalQuery (q : List (Bytes × Bytes)) : Text :=
  joinWith '&' (((q.map fun p => (encode p.1, encode p.2)).mergeSort pairLe).map
    fun (k, v) => k ++ '=' :: v)

def sha256Header : Text := "x-amz-content-sha256".toList

def payload (r : Request) : Option Text :=
  match r.header sha256Header with
  | [] => some "UNSIGNED-PAYLOAD".toList
  | v :: _ => v

def pathText (p : Text) : Text := if p = [] then ['/'] else p

/-- `canonical_request`, by line. -/
def canonicalLines (signed : List Text) (r : Request) : Option (List Text) :=
  (payload r).bind fun payload => (signed.mapM fun n => (covered r n).map fun v => n ++ ':' :: v).map
    fun headers => [r.method, pathText r.path, canonicalQuery r.query] ++ headers ++
      [[], joinWith ';' signed, payload]

def canonical (signed : List Text) (r : Request) : Option Text :=
  (canonicalLines signed r).map (joinWith '\n')

/-- `missing_signed_header` finds nothing; `names` are the request's headers. -/
def signsEnough (signed names : List Text) : Bool :=
  signed.contains "host".toList && signed.contains sha256Header &&
    names.all fun n => !"x-amz-".toList.isPrefixOf n || signed.contains n

/-! ## Joining keeps things apart -/

theorem split_joinWith {c : Char} {as : List Text} (h0 : as ≠ []) (h : ∀ a ∈ as, c ∉ a) :
    split c (joinWith c as) = as := by
  match as, h0 with
  | [a], _ => simp [joinWith, split_plain (h a (by simp))]
  | a :: b :: rest, _ =>
    have ih := split_joinWith (as := b :: rest) (by simp) fun x hx => h x (List.mem_cons_of_mem _ hx)
    rw [joinWith, split_append, split_plain (h a (by simp)), ih]
    · rfl
    · simp

theorem joinWith_inj {c : Char} {as bs : List Text} (h0 : as ≠ []) (h0' : bs ≠ [])
    (h : ∀ a ∈ as, c ∉ a) (h' : ∀ b ∈ bs, c ∉ b) (heq : joinWith c as = joinWith c bs) : as = bs := by
  rw [← split_joinWith h0 h, heq, split_joinWith h0' h']

theorem mem_joinWith {c d : Char} {as : List Text} (h : d ∈ joinWith c as) :
    d = c ∨ ∃ a ∈ as, d ∈ a := by
  match as with
  | [] => simp [joinWith] at h
  | [a] => exact .inr ⟨a, by simp, h⟩
  | a :: b :: rest =>
    rw [joinWith] at h
    · simp only [List.mem_append, List.mem_cons] at h
      rcases h with h | h | h
      · exact .inr ⟨a, by simp, h⟩
      · exact .inl h
      · rcases mem_joinWith h with h | ⟨x, hx, h⟩
        · exact .inl h
        · exact .inr ⟨x, List.mem_cons_of_mem _ hx, h⟩
    · simp

/-! ## Encoding is one to one -/

theorem hexUpper_inj : ∀ a < 16, ∀ b < 16, hexUpper a = hexUpper b → a = b := by decide

theorem unreserved_char : ∀ b : UInt8, unreserved b = true →
    Char.ofNat b.toNat ≠ '%' ∧ Char.ofNat b.toNat ≠ '&' ∧ Char.ofNat b.toNat ≠ '=' ∧
      Char.ofNat b.toNat ≠ '\n' := by
  intro b h
  have key : ∀ n < 256, unreserved (UInt8.ofNat n) = true → Char.ofNat n ≠ '%' ∧ Char.ofNat n ≠ '&' ∧
      Char.ofNat n ≠ '=' ∧ Char.ofNat n ≠ '\n' := by decide +kernel
  exact key b.toNat b.toNat_lt (by simpa using h)

theorem ofNat_inj {a b : UInt8} (h : Char.ofNat a.toNat = Char.ofNat b.toNat) : a = b := by
  have key : ∀ n < 256, (Char.ofNat n).toNat = n := by decide +kernel
  have e (n : UInt8) := key n.toNat n.toNat_lt
  exact UInt8.toNat_inj.mp (by rw [← e a, h, e b])

theorem encode_inj {a b : Bytes} (h : encode a = encode b) : a = b := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => rfl
    | cons y b => simp [encode, encodeByte] at h; split at h <;> simp at h
  | cons x a ih =>
    cases b with
    | nil => simp [encode, encodeByte] at h; split at h <;> simp at h
    | cons y b =>
      simp only [encode, List.flatMap_cons] at h ih
      unfold encodeByte at h
      split at h <;> split at h
      · simp only [List.cons_append, List.nil_append, List.cons.injEq] at h
        rw [ofNat_inj h.1, ih h.2]
      · rename_i hx _
        simp only [List.cons_append, List.nil_append, List.cons.injEq] at h
        exact absurd h.1 (unreserved_char x hx).1
      · rename_i _ hy
        simp only [List.cons_append, List.nil_append, List.cons.injEq] at h
        exact absurd h.1.symm (unreserved_char y hy).1
      · simp only [List.cons_append, List.nil_append, List.cons.injEq, true_and] at h
        have hx := x.toNat_lt
        have hy := y.toNat_lt
        have h1 := hexUpper_inj _ (by omega) _ (by omega) h.1
        have h2 := hexUpper_inj _ (by omega) _ (by omega) h.2.1
        rw [ih h.2.2, UInt8.toNat_inj.mp (by omega : x.toNat = y.toNat)]

theorem hexUpper_char : ∀ n < 16, hexUpper n ≠ '&' ∧ hexUpper n ≠ '=' ∧ hexUpper n ≠ '\n' := by decide

theorem encode_chars {s : Bytes} {c : Char} (hc : c ∈ encode s) : c ≠ '&' ∧ c ≠ '=' ∧ c ≠ '\n' := by
  obtain ⟨b, _, hc⟩ := List.mem_flatMap.mp hc
  unfold encodeByte at hc
  split at hc
  · simp at hc; subst hc; exact (unreserved_char b ‹_›).2
  · have := b.toNat_lt
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
    rcases hc with rfl | rfl | rfl
    · decide
    · exact hexUpper_char _ (by omega)
    · exact hexUpper_char _ (by omega)

/-! ## The query -/

theorem pairLe_trans (a b c : Text × Text) (h : pairLe a b = true) (h' : pairLe b c = true) :
    pairLe a c = true := by
  simp only [pairLe, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at *
  rcases h with h | ⟨h, h1⟩ <;> rcases h' with h' | ⟨h', h2⟩
  · exact .inl (List.lt_trans h h')
  · exact .inl (h' ▸ h)
  · exact .inl (h ▸ h')
  · exact .inr ⟨h.trans h', List.le_trans h1 h2⟩

/-- **The signed text of a query determines its parameters**, though not the order
they were sent in. -/
theorem query_perm {q q' : List (Bytes × Bytes)} (h : canonicalQuery q = canonicalQuery q') :
    q.Perm q' := by
  let enc (p : Bytes × Bytes) : Text × Text := (encode p.1, encode p.2)
  let text (p : Text × Text) : Text := p.1 ++ '=' :: p.2
  have hinj : ∀ {l l' : List (Bytes × Bytes)}, (l.map enc).map text = (l'.map enc).map text → l = l' := by
    intro l
    induction l with
    | nil => intro l' h; cases l' <;> simp at h ⊢
    | cons a l ih =>
      intro l' h
      cases l' with
      | nil => simp at h
      | cons b l' =>
        simp only [List.map_cons, List.cons.injEq] at h
        obtain ⟨h1, h2⟩ := split_unique (fun hm => (encode_chars hm).2.1 rfl)
          (fun hm => (encode_chars hm).2.1 rfl) h.1
        rw [ih h.2, Prod.ext (encode_inj h1) (encode_inj h2)]
  -- `enc` can be undone.
  classical
  let dec (p : Text × Text) : Bytes × Bytes := if h : ∃ x, enc x = p then h.choose else ([], [])
  have hdec (l : List (Bytes × Bytes)) : (l.map enc).map dec = l := by
    rw [List.map_map, List.map_congr_left (g := id), List.map_id]
    intro x _
    have h : ∃ y, enc y = enc x := ⟨x, rfl⟩
    simp only [Function.comp_apply, dec, h, ↓reduceDIte, id_eq]
    have := Prod.mk.inj h.choose_spec
    exact Prod.ext (encode_inj this.1) (encode_inj this.2)
  -- What is sorted is of the form that `enc` makes.
  have hin (q : List (Bytes × Bytes)) : ∀ p ∈ (q.map enc).mergeSort pairLe, ∃ x, enc x = p := fun p hp => by
    obtain ⟨x, _, h⟩ := List.mem_map.mp (List.mem_mergeSort.mp hp); exact ⟨x, h⟩
  have hinj : ∀ {l l' : List (Text × Text)}, (∀ p ∈ l, ∃ x, enc x = p) → (∀ p ∈ l', ∃ x, enc x = p) →
      l.map text = l'.map text → l = l' := by
    intro l
    induction l with
    | nil => intro l' _ _ h; cases l' <;> simp at h ⊢
    | cons a l ih =>
      intro l' h1 h2 h
      cases l' with
      | nil => simp at h
      | cons b l' =>
        simp only [List.map_cons, List.cons.injEq] at h
        obtain ⟨x, rfl⟩ := h1 a (by simp)
        obtain ⟨y, rfl⟩ := h2 b (by simp)
        obtain ⟨h3, h4⟩ := split_unique (fun hm => (encode_chars hm).2.1 rfl)
          (fun hm => (encode_chars hm).2.1 rfl) h.1
        rw [ih (fun p hp => h1 p (List.mem_cons_of_mem _ hp))
          (fun p hp => h2 p (List.mem_cons_of_mem _ hp)) h.2, Prod.ext (x := enc x) (y := enc y) h3 h4]
  have hamp {l : List (Text × Text)} (hl : ∀ p ∈ l, ∃ x, enc x = p) : ∀ a ∈ l.map text, '&' ∉ a := by
    simp only [List.mem_map, forall_exists_index, and_imp]
    rintro _ p hp rfl hm
    obtain ⟨x, rfl⟩ := hl p hp
    simp only [text, enc, List.mem_append, List.mem_cons] at hm
    rcases hm with hm | hm | hm
    · exact (encode_chars hm).1 rfl
    · revert hm; decide
    · exact (encode_chars hm).1 rfl
  have hnil {l : List (Text × Text)} (h : joinWith '&' (l.map text) = []) : l = [] := by
    match l with
    | [] => rfl
    | [a] => simp [joinWith, text] at h
    | a :: b :: s => simp [joinWith, text] at h
  change joinWith '&' (((q.map enc).mergeSort pairLe).map text) =
    joinWith '&' (((q'.map enc).mergeSort pairLe).map text) at h
  have : (q.map enc).mergeSort pairLe = (q'.map enc).mergeSort pairLe := by
    by_cases h0 : (q.map enc).mergeSort pairLe = []
    · rw [h0] at h ⊢; exact (hnil h.symm).symm
    · have h0' : (q'.map enc).mergeSort pairLe ≠ [] := fun e => h0 (hnil (by rw [h, e]; rfl))
      exact hinj (hin q) (hin q')
        (joinWith_inj (by simpa using h0) (by simpa using h0') (hamp (hin q)) (hamp (hin q')) h)
  have hp : (q.map enc).Perm (q'.map enc) :=
    (List.mergeSort_perm _ pairLe).symm.trans (this ▸ List.mergeSort_perm _ pairLe)
  have := hp.map dec
  rwa [hdec, hdec] at this

/-- What `parse_query` makes of parameters: one that is repeated has the last
value in order. -/
def params (le : Bytes × Bytes → Bytes × Bytes → Bool) (q : List (Bytes × Bytes)) (k : Bytes) :
    Option Bytes := (((q.mergeSort le).filter (·.1 == k)).getLast?).map (·.2)

/-- So **their order, which isn't signed, doesn't matter**. -/
theorem params_perm {le : Bytes × Bytes → Bytes × Bytes → Bool}
    (htrans : ∀ a b c, le a b = true → le b c = true → le a c = true)
    (htotal : ∀ a b, (le a b || le b a) = true)
    (hanti : ∀ a b, le a b = true → le b a = true → a = b)
    {q q' : List (Bytes × Bytes)} (h : q.Perm q') : params le q = params le q' := by
  have : q.mergeSort le = q'.mergeSort le :=
    ((List.mergeSort_perm q le).trans (h.trans (List.mergeSort_perm q' le).symm)).eq_of_pairwise
      (fun a b _ _ => hanti a b) (List.pairwise_mergeSort htrans htotal q)
      (List.pairwise_mergeSort htrans htotal q')
  funext k; simp [params, this]

/-! ## Whole requests -/

theorem words_chars {v w : Text} {c : Char} (hw : w ∈ words v) (hc : c ∈ w) : isSpace c = false := by
  fun_induction words v generalizing w with
  | case1 => simp at hw
  | case2 x xs hx ih => exact ih hw hc
  | case3 x hx => simp at hw; subst hw; simp at hc; subst hc; simpa using hx
  | case4 x hx y ys hy ih =>
    rcases List.mem_cons.mp hw with rfl | hw
    · simp at hc; subst hc; simpa using hx
    · exact ih hw hc
  | case5 x hx y ys hy hwords ih =>
    rw [hwords] at hw
    simp at hw; subst hw; simp at hc; subst hc; simpa using hx
  | case6 x hx y ys hy w' ws hwords ih =>
    rw [hwords] at hw ih
    rcases List.mem_cons.mp hw with rfl | hw
    · rcases List.mem_cons.mp hc with rfl | hc
      · simpa using hx
      · exact ih List.mem_cons_self hc
    · exact ih (List.mem_cons_of_mem _ hw) hc

theorem headerValue_newline (v : Text) : '\n' ∉ headerValue v := fun hm => by
  rcases mem_joinWith hm with h | ⟨w, hw, h⟩
  · revert h; decide
  · have := words_chars hw h; revert this; decide

theorem covered_newline {r : Request} {n v : Text} (h : covered r n = some v) : '\n' ∉ v := by
  unfold covered at h
  split at h
  · simp at h
  · obtain ⟨vs, hvs, rfl⟩ := Option.map_eq_some_iff.mp h
    intro hm
    rcases mem_joinWith hm with h | ⟨w, hw, h⟩
    · revert h; decide
    · obtain ⟨o, _, ho⟩ := Grants.mem_mapM hvs hw
      obtain ⟨x, _, rfl⟩ := Option.map_eq_some_iff.mp ho
      exact headerValue_newline x h

/-- What HTTP makes sure of: lines are lines. -/
structure Lines (signed : List Text) (r : Request) : Prop where
  method : '\n' ∉ r.method
  path : '\n' ∉ r.path
  payload : ∀ p, payload r = some p → '\n' ∉ p
  /-- They come from splitting a header's value at `;`. -/
  signed : signed ≠ [] ∧ ∀ n ∈ signed, '\n' ∉ n ∧ ';' ∉ n

/-- The value of a header, but for spaces; empty if there is none. -/
def value (r : Request) (n : Text) : Text := (((r.header n).headD (some [])).map headerValue).getD []

theorem value_covered {r : Request} {n v : Text} (hk : isKey n = true) (h : covered r n = some v) :
    v = value r n ∧ (r.header n).length ≤ 1 ∧ none ∉ r.header n := by
  unfold covered at h
  split at h
  · simp at h
  · rename_i hl
    simp only [hk, Bool.and_true, decide_eq_true_eq, Nat.not_lt] at hl
    match hh : r.header n with
    | [] => rw [hh] at h; simp [joinWith] at h; simp [value, hh, h, headerValue, words, joinWith]
    | [none] => rw [hh] at h; simp at h
    | [some x] => rw [hh] at h; simp [joinWith] at h; simp [value, hh, h]
    | _ :: _ :: _ => rw [hh] at hl; simp at hl

theorem mapM_lines {r : Request} {signed hs : List Text}
    (h : (signed.mapM fun n => (covered r n).map fun v => n ++ ':' :: v) = some hs) :
    hs.length = signed.length ∧ ∀ i (hi : i < signed.length) (hi' : i < hs.length),
      ∃ v, covered r signed[i] = some v ∧ hs[i] = signed[i] ++ ':' :: v := by
  induction signed generalizing hs with
  | nil => simp at h; subst h; simp
  | cons n signed ih =>
    simp only [List.mapM_cons, Option.bind_eq_bind, Option.pure_def, Option.bind_eq_some_iff,
      Option.some.injEq, Option.map_eq_some_iff] at h
    obtain ⟨_, ⟨v, hv, rfl⟩, hs', h', rfl⟩ := h
    obtain ⟨h1, h2⟩ := ih h'
    refine ⟨by simp [h1], fun i hi hi' => ?_⟩
    cases i with
    | zero => exact ⟨v, hv, rfl⟩
    | succ i => simpa using h2 i (by simpa using hi) (by simpa using hi')

theorem canonical_newline {signed : List Text} {r : Request} (hl : Lines signed r) {ls : List Text}
    (h : canonicalLines signed r = some ls) : ls ≠ [] ∧ ∀ l ∈ ls, '\n' ∉ l := by
  obtain ⟨p, hp, h⟩ := Option.bind_eq_some_iff.mp h
  obtain ⟨hs, hm, rfl⟩ := Option.map_eq_some_iff.mp h
  refine ⟨by simp, fun l hl' => ?_⟩
  simp only [List.cons_append, List.nil_append, List.mem_cons, List.mem_append, List.not_mem_nil,
    or_false] at hl'
  rcases hl' with rfl | rfl | rfl | hl' | rfl | rfl | rfl
  · exact hl.method
  · unfold pathText; split
    · decide
    · exact hl.path
  · intro hm
    rcases mem_joinWith hm with h | ⟨_, ha, h⟩
    · revert h; decide
    · obtain ⟨_, hp, rfl⟩ := List.mem_map.mp ha
      obtain ⟨_, _, rfl⟩ := List.mem_map.mp (List.mem_mergeSort.mp hp)
      simp only [List.mem_append, List.mem_cons] at h
      rcases h with h | h | h
      · exact (encode_chars h).2.2 rfl
      · revert h; decide
      · exact (encode_chars h).2.2 rfl
  · obtain ⟨n, hn, h⟩ := Grants.mem_mapM hm hl'
    obtain ⟨v, hv, rfl⟩ := Option.map_eq_some_iff.mp h
    have := (hl.signed.2 n hn).1
    have := covered_newline hv
    simp_all
  · simp
  · intro hm
    rcases mem_joinWith hm with h | ⟨n, hn, h⟩
    · revert h; decide
    · exact (hl.signed.2 n hn).1 h
  · exact hl.payload _ hp

/-- **Requests that are signed alike are the same request**, in all that is
signed: whoever sees one can't make another of it. Names and values of
parameters are the same; the headers that say what a request does have the same
value, but for spaces, and are there once at most. -/
theorem same_request {signed signed' : List Text} {r r' : Request} {t : Text}
    (hl : Lines signed r) (hl' : Lines signed' r')
    (h : canonical signed r = some t) (h' : canonical signed' r' = some t) :
    r.method = r'.method ∧ pathText r.path = pathText r'.path ∧ r.query.Perm r'.query ∧
      payload r = payload r' ∧ signed = signed' ∧
      ∀ n ∈ signed, covered r n = covered r' n ∧ (isKey n = true → value r n = value r' n) := by
  obtain ⟨ls, hls, rfl⟩ := Option.map_eq_some_iff.mp h
  obtain ⟨ls', hls', heq⟩ := Option.map_eq_some_iff.mp h'
  obtain ⟨h0, hn⟩ := canonical_newline hl hls
  obtain ⟨h0', hn'⟩ := canonical_newline hl' hls'
  obtain rfl := joinWith_inj h0' h0 hn' hn heq
  obtain ⟨p, hp, hls⟩ := Option.bind_eq_some_iff.mp hls
  obtain ⟨hs, hm, rfl⟩ := Option.map_eq_some_iff.mp hls
  obtain ⟨p', hp', hls'⟩ := Option.bind_eq_some_iff.mp hls'
  obtain ⟨hs', hm', heq⟩ := Option.map_eq_some_iff.mp hls'
  simp only [List.cons_append, List.nil_append, List.cons.injEq] at heq
  obtain ⟨hmeth, hpath, hquery, heq⟩ := heq
  obtain ⟨hhs, htail⟩ := List.append_inj' heq rfl
  simp only [List.cons.injEq, true_and, and_true] at htail
  obtain ⟨hsig, hpay⟩ := htail
  have hsig := joinWith_inj hl'.signed.1 hl.signed.1 (fun n hn => (hl'.signed.2 n hn).2)
    (fun n hn => (hl.signed.2 n hn).2) hsig
  subst hsig hhs hpay
  refine ⟨hmeth.symm, hpath.symm, (query_perm hquery).symm, by rw [hp, hp'], rfl, fun n hn => ?_⟩
  have hcov : covered r n = covered r' n := by
    obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hn
    obtain ⟨h1, h2⟩ := mapM_lines hm
    obtain ⟨_, h2'⟩ := mapM_lines hm'
    obtain ⟨v, hv, he⟩ := h2 i hi (by omega)
    obtain ⟨v', hv', he'⟩ := h2' i hi (by omega)
    rw [he] at he'
    simp only [List.append_cancel_left_eq, List.cons.injEq, true_and] at he'
    rw [hv, hv', he']
  refine ⟨hcov, fun hk => ?_⟩
  obtain ⟨_, _, hv⟩ : ∃ v, True ∧ covered r n = some v := by
    obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hn
    obtain ⟨h1, h2⟩ := mapM_lines hm
    obtain ⟨v, hv, _⟩ := h2 i hi (by omega)
    exact ⟨v, trivial, hv⟩
  rw [← (value_covered hk hv).1, ← (value_covered hk (hcov ▸ hv)).1]

/-- **Every header that says what a request does is signed.** -/
theorem keys_signed {signed names : List Text} (h : signsEnough signed names = true) :
    "host".toList ∈ signed ∧ sha256Header ∈ signed ∧
      ∀ n ∈ names, "x-amz-".toList.isPrefixOf n = true → n ∈ signed := by
  simp only [signsEnough, Bool.and_eq_true, List.contains_iff_mem, List.all_eq_true,
    Bool.or_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1, h.1.2, fun n hn hp => (h.2 n hn).resolve_left (by rw [hp]; exact Bool.noConfusion)⟩

end Ownlab.Sigv4
