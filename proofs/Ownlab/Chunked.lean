import Ownlab.Sigv4

/-!
# `aws-chunked` bodies (`ownlab-s3/src/chunked.rs`)

A body in chunks, each signed together with the signature before it. HMAC isn't
modelled: `mac` stands for signing with the request's key, and what can't be
forged is an assumption of the theorem that needs it.
-/

namespace Ownlab.Chunked

open PolicyText (Text split trim stripPrefix lowerChar)
open Grants (splitOnce)
open Sigv4 (Bytes)

/-! ## Reading -/

def ascii (s : String) : Bytes := s.toList.map fun c => UInt8.ofNat c.toNat

def isHex (b : UInt8) : Bool :=
  (48 ≤ b && b ≤ 57) || (65 ≤ b && b ≤ 70) || (97 ≤ b && b ≤ 102)

def hexValue (b : UInt8) : Nat :=
  if b ≤ 57 then b.toNat - 48 else if b ≤ 70 then b.toNat - 55 else b.toNat - 87

/-- `u64::from_str_radix(_, 16)`, for up to 16 bytes. -/
def parseHex (s : Bytes) : Option Nat :=
  let digits := match s with
    | 43 :: rest => rest
    | _ => s
  if digits = [] || digits.any (!isHex ·) then none
  else some (digits.foldl (fun n b => 16 * n + hexValue b) 0)

/-- What comes before and after the first `c`. -/
def cut (c : UInt8) : Bytes → Option (Bytes × Bytes)
  | [] => none
  | x :: xs => if x = c then some ([], xs) else (cut c xs).map fun (a, b) => (x :: a, b)

def dropPrefix : Bytes → Bytes → Option Bytes
  | [], s => some s
  | _ :: _, [] => none
  | p :: ps, x :: xs => if p = x then dropPrefix ps xs else none

structure Meta where
  size : Nat
  signature : Option Bytes
  deriving DecidableEq, Repr

/-- `parse_chunk_meta`, of a line without its newline. -/
def parseMeta (line : Bytes) : Option Meta :=
  if line.getLast? ≠ some 13 then none else
  let line := line.dropLast
  let (size, ext) := match cut 59 line with
    | some (size, ext) => (size, some ext)
    | none => (line, none)
  if 16 < size.length then none else
  (parseHex size).bind fun size =>
    match ext with
    | none => some ⟨size, none⟩
    | some ext => (dropPrefix (ascii "chunk-signature=") ext).bind fun sig =>
      if sig.length = 64 ∧ sig.all isHex then some ⟨size, some sig⟩ else none

/-- What is signed: the signature before, and a chunk or the trailing headers. -/
inductive Statement
  | chunk (prev data : Bytes)
  | trailer (prev : Bytes) (text : Text)
  deriving DecidableEq, Repr

abbrev Mac := Statement → Bytes

def Statement.data : Statement → Bytes
  | .chunk _ data => data
  | .trailer .. => []

/-- The body that was sent. -/
def body (ss : List Statement) : Bytes := ss.flatMap (·.data)

/-- `verify_trailers`: what it finds to be signed. -/
def readTrailers (mac : Option Mac) (prev block : Bytes) : Option (List Statement) :=
  if 16 * 1024 < block.length then none else
  (String.fromUTF8? ⟨block.toArray⟩).bind fun text =>
    let lines := (split '\n' text.toList).filter fun l => trim l ≠ []
    if 100 < lines.length then none else
    match mac with
    | none => some []
    | some mac =>
      if lines = [] then some [] else
      (lines.mapM fun l => (splitOnce ':' l).map fun (n, v) => ((trim n).map lowerChar, trim v)).bind
        fun hs =>
          let isSig (h : Text × Text) := h.1 = "x-amz-trailer-signature".toList
          let text := ((hs.filter (!isSig ·)).map fun (n, v) => n ++ ':' :: v ++ ['\n']).mergeSort
            (fun a b => decide (a ≤ b))
          (hs.filter (isSig ·)).getLast?.bind fun (_, sig) =>
            let s := Statement.trailer prev text.flatten
            if sig = (mac s).map (fun b => Char.ofNat b.toNat) then some [s] else none

/-- Longest line of a chunk, with its newline. -/
def maxMeta : Nat := 1024

theorem cut_length {c : UInt8} {b x y : Bytes} (h : cut c b = some (x, y)) : y.length < b.length := by
  induction b generalizing x with
  | nil => simp [cut] at h
  | cons z b ih =>
    unfold cut at h
    split at h
    · simp at h; simp [h.2]
    · obtain ⟨⟨a, r⟩, h1, h2⟩ := Option.map_eq_some_iff.mp h
      simp only [Prod.mk.injEq] at h2
      obtain ⟨_, rfl⟩ := h2
      have := ih h1
      simp; omega

theorem dropPrefix_length {a b c : Bytes} (h : dropPrefix a b = some c) :
    b.length = a.length + c.length := by
  induction a generalizing b with
  | nil => simp [dropPrefix] at h; simp [h]
  | cons x a ih =>
    cases b with
    | nil => simp [dropPrefix] at h
    | cons y b =>
      simp only [dropPrefix] at h
      split at h
      · have := ih h; simp; omega
      · simp at h

/-- `decode`: the chunks (and trailing headers) it accepts, in order. `mac` for a
signed body, whose first chunk is signed together with the request's signature. -/
def decode (mac : Option Mac) (prev b : Bytes) : Option (List Statement) :=
  match h : cut 10 b with
  | none => none
  | some (line, rest) =>
    if maxMeta ≤ line.length then none else
    match parseMeta line with
    | none => none
    | some m =>
      if rest.length < m.size then none else
      let s := Statement.chunk prev (rest.take m.size)
      let next := match mac with
        | none => some prev
        | some mac => if m.signature = some (mac s) then some (mac s) else none
      match next with
      | none => none
      | some next =>
        if m.size = 0 then (readTrailers mac next rest).map (s :: ·)
        else match _h' : dropPrefix [13, 10] (rest.drop m.size) with
          | none => none
          | some rest' => (decode mac next rest').map (s :: ·)
termination_by b.length
decreasing_by
  have h1 := cut_length h
  have h2 := dropPrefix_length _h'
  simp at h2; omega

/-! ## Writing -/

def hexDigit (n : Nat) : UInt8 := if n < 10 then UInt8.ofNat (48 + n) else UInt8.ofNat (87 + n)

def hexText (n : Nat) : Bytes :=
  if n < 16 then [hexDigit n] else hexText (n / 16) ++ [hexDigit (n % 16)]
termination_by n

/-- A chunk as clients write it. -/
def writeChunk (sig : Option Bytes) (data : Bytes) : Bytes :=
  hexText data.length ++ (match sig with
    | none => []
    | some sig => 59 :: ascii "chunk-signature=" ++ sig) ++ [13, 10] ++ data

/-- Chunks, and the last, empty one. -/
def write (mac : Option Mac) (prev : Bytes) : List Bytes → Bytes
  | [] => writeChunk (mac.map (· (.chunk prev []))) [] ++ [13, 10]
  | c :: cs => writeChunk (mac.map (· (.chunk prev c))) c ++ [13, 10] ++
      write mac ((mac.map (· (.chunk prev c))).getD prev) cs

/-- What a client that sends these chunks signs. -/
def statements (mac : Option Mac) (prev : Bytes) : List Bytes → List Statement
  | [] => [.chunk prev []]
  | c :: cs => .chunk prev c :: statements mac ((mac.map (· (.chunk prev c))).getD prev) cs

/-! ## Numbers and lines -/

theorem hexDigit_spec : ∀ n < 16, isHex (hexDigit n) = true ∧ hexValue (hexDigit n) = n ∧
    hexDigit n ≠ 43 ∧ hexDigit n ≠ 59 ∧ hexDigit n ≠ 10 := by decide

theorem hexText_spec (n : Nat) : hexText n ≠ [] ∧
    (∀ b ∈ hexText n, isHex b = true ∧ b ≠ 43 ∧ b ≠ 59 ∧ b ≠ 10) ∧
    (hexText n).foldl (fun n b => 16 * n + hexValue b) 0 = n := by
  fun_induction hexText n with
  | case1 n h => have := hexDigit_spec n h; simp_all
  | case2 n h ih =>
    obtain ⟨_, h2, h3⟩ := ih
    have := hexDigit_spec (n % 16) (by omega)
    refine ⟨by simp, fun b hb => ?_, ?_⟩
    · rcases List.mem_append.mp hb with hb | hb
      · exact h2 b hb
      · simp at hb; subst hb; exact ⟨this.1, this.2.2⟩
    · rw [List.foldl_append, h3]
      simp only [List.foldl_cons, List.foldl_nil, this.2.1]
      omega

theorem hexText_length {n k : Nat} (h0 : 0 < k) (h : n < 16 ^ k) : (hexText n).length ≤ k := by
  induction k generalizing n with
  | zero => omega
  | succ k ih =>
    unfold hexText
    split
    · simp
    · rename_i hn
      have : 0 < k := by
        rcases Nat.eq_zero_or_pos k with rfl | hk
        · simp at h; omega
        · exact hk
      have := ih this (n := n / 16) (by rw [Nat.pow_succ] at h; omega)
      simp; omega

theorem parse_hexText (n : Nat) : parseHex (hexText n) = some n := by
  obtain ⟨h1, h2, h3⟩ := hexText_spec n
  unfold parseHex
  split
  · rename_i heq; exact absurd rfl (h2 43 (heq ▸ List.mem_cons_self)).2.1
  · simp only [h3]
    rw [ite_eq_right]
    simp only [Bool.or_eq_true, decide_eq_true_eq, List.any_eq_true, not_or, not_exists, not_and]
    exact ⟨h1, fun b hb => by simp [(h2 b hb).1]⟩

theorem cut_append {c : UInt8} {a b : Bytes} (h : c ∉ a) : cut c (a ++ c :: b) = some (a, b) := by
  induction a with
  | nil => simp [cut]
  | cons x a ih =>
    simp only [List.mem_cons, not_or] at h
    simp [cut, Ne.symm h.1, ih h.2]

theorem cut_none {c : UInt8} {a : Bytes} (h : c ∉ a) : cut c a = none := by
  induction a with
  | nil => rfl
  | cons x a ih =>
    simp only [List.mem_cons, not_or] at h
    simp [cut, Ne.symm h.1, ih h.2]

theorem dropPrefix_append (a b : Bytes) : dropPrefix a (a ++ b) = some b := by
  induction a with
  | nil => rfl
  | cons x a ih => simpa [dropPrefix] using ih

/-- 64 hexadecimal digits. -/
def IsSignature (s : Bytes) : Prop := s.length = 64 ∧ s.all isHex = true

/-- The line of a chunk, without its newline. -/
def metaLine (size : Nat) (sig : Option Bytes) : Bytes :=
  hexText size ++ (match sig with
    | none => []
    | some sig => 59 :: ascii "chunk-signature=" ++ sig) ++ [13]

theorem writeChunk_eq (sig : Option Bytes) (data rest : Bytes) :
    writeChunk sig data ++ rest = metaLine data.length sig ++ 10 :: (data ++ rest) := by
  simp [writeChunk, metaLine]

theorem metaLine_spec {size : Nat} {sig : Option Bytes} (h : size < 2 ^ 64)
    (hs : ∀ s, sig = some s → IsSignature s) :
    10 ∉ metaLine size sig ∧ (metaLine size sig).length < maxMeta ∧
      parseMeta (metaLine size sig) = some ⟨size, sig⟩ := by
  obtain ⟨_, h2, _⟩ := hexText_spec size
  have hl := hexText_length (k := 16) (n := size) (by omega) (by omega)
  have h59 : (59 : UInt8) ∉ hexText size := fun hm => (h2 _ hm).2.2.1 rfl
  have h10 : (10 : UInt8) ∉ hexText size := fun hm => (h2 _ hm).2.2.2 rfl
  have hlast (a : Bytes) : (a ++ [13]).getLast? = some 13 ∧ (a ++ [13]).dropLast = a := by simp
  cases sig with
  | none =>
    refine ⟨by simp [metaLine, h10], by simp [metaLine, maxMeta]; omega, ?_⟩
    simp only [metaLine, List.append_nil, parseMeta, (hlast _).1, (hlast _).2, cut_none h59]
    simp [show ¬ 16 < (hexText size).length by omega, parse_hexText]
  | some s =>
    obtain ⟨hs1, hs2⟩ := hs s rfl
    have hs10 : (10 : UInt8) ∉ s := fun hm => by
      have := List.all_eq_true.mp hs2 _ hm; revert this; decide
    have ha : (10 : UInt8) ∉ ascii "chunk-signature=" ∧ (ascii "chunk-signature=").length = 16 := by
      decide
    refine ⟨?_, ?_, ?_⟩
    · simp [metaLine, h10, hs10, ha.1]
    · simp only [metaLine, maxMeta, List.length_append, List.length_cons, List.length_nil, hs1, ha.2]
      omega
    · simp only [metaLine, parseMeta, (hlast _).1, (hlast _).2, List.cons_append, cut_append h59,
        dropPrefix_append]
      simp [show ¬ 16 < (hexText size).length by omega, parse_hexText, hs1]
      simpa using hs2

theorem trailers_none (mac : Option Mac) (prev : Bytes) : readTrailers mac prev [13, 10] = some [] := by
  have : (String.fromUTF8? ⟨([13, 10] : Bytes).toArray⟩) = some "\r\n" := by decide +kernel
  have hl : (split '\n' "\r\n".toList).filter (fun l => trim l ≠ []) = [] := by decide +kernel
  unfold readTrailers
  rw [this]
  simp only [Option.bind_some, hl]
  cases mac <;> simp

/-- **What a client writes is read back**, signed or not, whatever is in it. -/
theorem decode_write {mac : Option Mac} (hmac : ∀ m, mac = some m → ∀ s, IsSignature (m s))
    {prev : Bytes} {cs : List Bytes} (h : ∀ c ∈ cs, c ≠ [] ∧ c.length < 2 ^ 64) :
    decode mac prev (write mac prev cs) = some (statements mac prev cs) := by
  have hsig (s : Statement) : ∀ x, mac.map (· s) = some x → IsSignature x := fun x hx => by
    obtain ⟨m, hm, rfl⟩ := Option.map_eq_some_iff.mp hx; exact hmac m hm s
  induction cs generalizing prev with
  | nil =>
    obtain ⟨h1, h2, h3⟩ := metaLine_spec (size := ([] : Bytes).length) (by simp) (hsig (.chunk prev []))
    rw [write, writeChunk_eq, decode]
    split
    · rename_i hc; rw [cut_append h1] at hc; simp at hc
    · rename_i line rest hc
      rw [cut_append h1] at hc
      simp only [Option.some.injEq, Prod.mk.injEq] at hc
      obtain ⟨rfl, rfl⟩ := hc
      simp only [Nat.not_le.mpr h2, ↓reduceIte, h3]
      cases mac <;> simp [statements, trailers_none]
  | cons c cs ih =>
    obtain ⟨hc0, hcl⟩ := h c (by simp)
    have ih := fun prev => ih (prev := prev) fun x hx => h x (List.mem_cons_of_mem _ hx)
    obtain ⟨h1, h2, h3⟩ := metaLine_spec hcl (hsig (.chunk prev c))
    rw [write, List.append_assoc, writeChunk_eq, decode]
    split
    · rename_i hc; rw [cut_append h1] at hc; simp at hc
    · rename_i line rest hc
      rw [cut_append h1] at hc
      simp only [Option.some.injEq, Prod.mk.injEq] at hc
      obtain ⟨rfl, rfl⟩ := hc
      simp only [Nat.not_le.mpr h2, ↓reduceIte, h3]
      have hrest (r : Bytes) : dropPrefix [13, 10] ((c ++ ([13, 10] ++ r)).drop c.length) = some r := by
        rw [List.drop_left]; exact dropPrefix_append _ _
      cases mac with
      | none =>
        simp only [Option.map_none, Option.getD_none, List.take_left, hc0,
          List.length_eq_zero_iff, ↓reduceIte, statements]
        rw [ite_eq_right (by simp)]
        split
        · rename_i hd; rw [hrest] at hd; simp at hd
        · rename_i hd; rw [hrest] at hd; obtain rfl := Option.some.inj hd; rw [ih]; rfl
      | some m =>
        simp only [Option.map_some, Option.getD_some, List.take_left, hc0,
          List.length_eq_zero_iff, ↓reduceIte, statements]
        rw [ite_eq_right (by simp)]
        split
        · rename_i hd; rw [hrest] at hd; simp at hd
        · rename_i hd; rw [hrest] at hd; obtain rfl := Option.some.inj hd; rw [ih]; rfl

/-! ## Signed bodies -/

theorem mem_statements {mac : Mac} {prev : Bytes} {cs : List Bytes} {s : Statement}
    (h : s ∈ statements (some mac) prev cs) : ∃ p d, s = .chunk p d := by
  induction cs generalizing prev with
  | nil => simp [statements] at h; exact ⟨_, _, h⟩
  | cons c cs ih =>
    rcases List.mem_cons.mp h with rfl | h
    · exact ⟨_, _, rfl⟩
    · exact ih h

/-- The signature that a statement continues from. -/
def Statement.prev : Statement → Bytes
  | .chunk p _ => p
  | .trailer p _ => p

theorem decode_cases {mac : Mac} {prev b : Bytes} {ss : List Statement}
    (h : decode (some mac) prev b = some ss) :
    ∃ d ss', ss = .chunk prev d :: ss' ∧
      ((d = [] ∧ ∃ r, readTrailers (some mac) (mac (.chunk prev d)) r = some ss') ∨
        (d ≠ [] ∧ ∃ r, r.length < b.length ∧ decode (some mac) (mac (.chunk prev d)) r = some ss')) := by
  unfold decode at h
  split at h
  · simp at h
  rename_i line rest hc
  split at h
  · simp at h
  split at h
  · simp at h
  rename_i m _
  split at h
  · simp at h
  rename_i hlen
  simp only at h
  split at h
  · simp at h
  rename_i next hnext
  split at hnext
  · obtain rfl := Option.some.inj hnext
    split at h
    · rename_i h0
      obtain ⟨ss', h1, rfl⟩ := Option.map_eq_some_iff.mp h
      exact ⟨_, ss', rfl, .inl ⟨by simp [h0], rest, h1⟩⟩
    · rename_i h0
      split at h
      · simp at h
      · rename_i rest' hd
        obtain ⟨ss', h1, rfl⟩ := Option.map_eq_some_iff.mp h
        refine ⟨_, ss', rfl, .inr ⟨fun e => ?_, rest', ?_, h1⟩⟩
        · have := congrArg List.length e
          rw [List.length_take, List.length_nil] at this; omega
        · have h1 := cut_length hc
          have h2 := dropPrefix_length hd
          simp at h2; omega
  · simp at hnext

/-- The last statement is about the trailing headers, if there are any. -/
theorem trailers_cases {mac : Mac} {prev r : Bytes} {ss : List Statement}
    (h : readTrailers (some mac) prev r = some ss) : ss = [] ∨ ∃ t, ss = [.trailer prev t] := by
  unfold readTrailers at h
  split at h
  · simp at h
  obtain ⟨_, _, h⟩ := Option.bind_eq_some_iff.mp h
  simp only at h
  split at h
  · simp at h
  split at h
  · exact .inl (Option.some.inj h).symm
  obtain ⟨_, _, h⟩ := Option.bind_eq_some_iff.mp h
  obtain ⟨_, _, h⟩ := Option.bind_eq_some_iff.mp h
  split at h
  · exact .inr ⟨_, (Option.some.inj h).symm⟩
  · simp at h

theorem prev_unique {all : List Statement} (hd : (all.map (·.prev)).Nodup) {p : Bytes} :
    ∀ s ∈ all, s.prev = p → ∀ s' ∈ all, s'.prev = p → s = s' := by
  induction all with
  | nil => simp
  | cons a all ih =>
    simp only [List.map_cons, List.nodup_cons, List.mem_map, not_exists, not_and] at hd
    intro s hs h1 s' hs' h2
    rcases List.mem_cons.mp hs with rfl | h3 <;> rcases List.mem_cons.mp hs' with rfl | h4
    · rfl
    · exact absurd (h2.trans h1.symm) (hd.1 _ h4)
    · exact absurd (h1.trans h2.symm) (hd.1 _ h3)
    · exact ih hd.2 s h3 h1 s' h4 h2

/-- **A signed body is accepted as it was signed, or not at all**: no chunk of it can
be altered, dropped, added, or moved, nor the end cut off. That is, if all that the
key's holder signed for this request are the statements about the chunks `cs` (and
perhaps `t`, about trailing headers), and signatures can't be forged, then a body
that is accepted has these very chunks. `hdistinct` says that no two of the
signatures are alike. -/
theorem signed_body {mac : Mac} {seed b : Bytes} {cs : List Bytes} {ss : List Statement}
    {trailer : List Statement} (hcs : ∀ c ∈ cs, c ≠ []) (htr : ∀ s ∈ trailer, ∃ p t, s = .trailer p t)
    (hdistinct : ((statements (some mac) seed cs).map (·.prev)).Nodup)
    (h : decode (some mac) seed b = some ss)
    (unforged : ∀ s ∈ ss, s ∈ statements (some mac) seed cs ∨ s ∈ trailer) :
    body ss = cs.flatten := by
  -- More generally, for what is left after some chunks.
  suffices ∀ (n : Nat) (all : List Statement) (seed b : Bytes) (cs : List Bytes) (ss : List Statement),
      b.length ≤ n → (∀ c ∈ cs, c ≠ []) → (all.map (·.prev)).Nodup →
      statements (some mac) seed cs <:+ all → decode (some mac) seed b = some ss →
      (∀ s ∈ ss, s ∈ all ∨ s ∈ trailer) → body ss = cs.flatten from
    this b.length _ seed b cs ss (Nat.le_refl _) hcs hdistinct List.suffix_rfl h unforged
  clear h unforged hdistinct hcs
  intro n
  induction n with
  | zero =>
    intro all seed b cs ss hn _ _ _ h _
    have : b = [] := List.eq_nil_of_length_eq_zero (by omega)
    subst this
    unfold decode at h; simp [cut] at h
  | succ n ih =>
    intro all seed b cs ss hn hcs hd hsuf h hall
    obtain ⟨d, ss', rfl, hcase⟩ := decode_cases h
    -- Only one signed statement continues from `seed`.
    have huniq := prev_unique hd (p := seed)
    have hin : Statement.chunk seed d ∈ all := (hall _ (by simp)).resolve_right fun hm => by
      obtain ⟨_, _, h⟩ := htr _ hm; simp at h
    cases cs with
    | nil =>
      have := huniq _ hin rfl (.chunk seed []) (hsuf.subset (by simp [statements])) rfl
      simp only [Statement.chunk.injEq, true_and] at this
      subst this
      rcases hcase with ⟨_, r, hr⟩ | ⟨h0, _⟩
      · rcases trailers_cases hr with rfl | ⟨t, rfl⟩ <;> rfl
      · exact absurd rfl h0
    | cons c cs =>
      have := huniq _ hin rfl (.chunk seed c) (hsuf.subset (by simp [statements])) rfl
      simp only [Statement.chunk.injEq, true_and] at this
      subst this
      rcases hcase with ⟨h0, _⟩ | ⟨_, r, hr, hrec⟩
      · exact absurd h0 (hcs d (by simp))
      · have hsuf' : statements (some mac) (mac (.chunk seed d)) cs <:+ all :=
          (List.suffix_cons _ _).trans hsuf
        have := ih all _ r cs ss' (by omega) (fun x hx => hcs x (List.mem_cons_of_mem _ hx)) hd hsuf'
          hrec fun s hs => hall s (List.mem_cons_of_mem _ hs)
        simp only [body, List.flatMap_cons, Statement.data, List.flatten_cons] at this ⊢
        rw [this]

end Ownlab.Chunked
