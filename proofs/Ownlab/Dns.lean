import Ownlab.Learned

/-!
# DNS messages (`ownlab-net/src/dns.rs`) and held packets (`tailnet.rs`)

These are read from bytes that instances and whoever runs a name's DNS send.
What a query's name is decides which hostname rules it falls under, so it has to
be the name that is asked upstream; and only the answer to that may open anything.
-/

namespace Ownlab.Dns

open Nft (Family)

abbrev Bytes := List UInt8

/-- Two bytes, the high one first. -/
def be16 (n : Nat) : Bytes := [UInt8.ofNat (n / 256), UInt8.ofNat n]

def be32 (n : Nat) : Bytes := be16 (n / 65536) ++ be16 n

/-- The number `bytes` are, the high one first. -/
def num (bytes : Bytes) : Nat := bytes.foldl (fun n b => 256 * n + b.toNat) 0

/-- An address of `n` bytes. -/
def octets : Nat → Nat → Bytes
  | 0, _ => []
  | n + 1, a => octets n (a / 256) ++ [UInt8.ofNat a]

def lower (b : UInt8) : UInt8 := if 65 ≤ b ∧ b ≤ 90 then b + 32 else b

def dot : UInt8 := 46

/-! ## Reading -/

/-- The labels of a name, and what comes after it. No compression, and no dots in
labels. -/
def readName (b : Bytes) : Option (List Bytes × Bytes) :=
  match b with
  | [] => none
  | n :: rest =>
    if n = 0 then some ([], rest)
    else if 64 ≤ n.toNat || rest.length < n.toNat || (rest.take n.toNat).contains dot then none
    else (readName (rest.drop n.toNat)).map fun (ls, r) => (rest.take n.toNat :: ls, r)
termination_by b.length
decreasing_by simp only [List.length_drop, List.length_cons]; omega

structure Query where
  id : Nat
  flags : Nat
  labels : List Bytes
  qtype : Nat
  qclass : Nat
  /-- As it was on the wire. -/
  question : Bytes
  deriving DecidableEq, Repr

/-- `Query::name`: what rules are matched against. -/
def nameText : List Bytes → Bytes
  | [] => []
  | [l] => l.map lower
  | l :: ls => l.map lower ++ dot :: nameText ls

/-- `parse_query`. -/
def parseQuery (b : Bytes) : Option Query :=
  let flags := num ((b.drop 2).take 2)
  if b.length < 12 || 0x8000 ≤ flags || num ((b.drop 4).take 2) ≠ 1 then none else
  match readName (b.drop 12) with
  | none => none
  | some (labels, rest) =>
    if rest.length < 4 then none else
    some { id := num (b.take 2), flags, labels, qtype := num (rest.take 2)
           qclass := num ((rest.drop 2).take 2)
           question := (b.drop 12).take (b.length - 12 - rest.length + 4) }

/-- `skip_name`: what comes after a name, which may be compressed. -/
def skipName (b : Bytes) : Option Bytes :=
  match b with
  | [] => none
  | n :: rest =>
    if 192 ≤ n.toNat then some (rest.drop 1)
    else if n = 0 then some rest
    else skipName (rest.drop n.toNat)
termination_by b.length
decreasing_by simp only [List.length_drop, List.length_cons]; omega

def skipQuestions : Nat → Bytes → Option Bytes
  | 0, b => some b
  | n + 1, b => (skipName b).bind fun r => skipQuestions n (r.drop 4)

/-- An address and its TTL. -/
abbrev Address := Learned.Record

def readAnswers : Nat → Bytes → List Address
  | 0, _ => []
  | n + 1, b =>
    match skipName b with
    | none => []
    | some r =>
      if r.length < 10 then [] else
      let rtype := num (r.take 2)
      let ttl := num ((r.drop 4).take 4)
      let len := num ((r.drop 8).take 2)
      let data := r.drop 10
      let here : List Address :=
        if rtype = 1 ∧ len = 4 ∧ 4 ≤ data.length then [⟨.v4, num (data.take 4), ttl⟩]
        else if rtype = 28 ∧ len = 16 ∧ 16 ≤ data.length then [⟨.v6, num (data.take 16), ttl⟩]
        else []
      here ++ readAnswers n (data.drop len)

/-- `answer_addresses`. -/
def answerAddresses (b : Bytes) : List Address :=
  if b.length < 12 then [] else
  match skipQuestions (num ((b.drop 4).take 2)) (b.drop 12) with
  | none => []
  | some r => readAnswers (num ((b.drop 6).take 2)) r

/-- `is_response_to`. -/
def isResponseTo (q : Query) (r : Bytes) : Bool :=
  decide (12 + q.question.length ≤ r.length) && r.take 2 == be16 q.id &&
    decide (128 ≤ (r.getD 2 0).toNat) && (r.drop 4).take 2 == be16 1 &&
    ((r.drop 12).take q.question.length).map lower == q.question.map lower

/-! ## Writing -/

/-- The addresses a query asks for. -/
def Query.wants (q : Query) (a : Family × Nat) : Bool :=
  q.qclass == 1 && match a.1 with
    | .v4 => q.qtype == 1
    | .v6 => q.qtype == 28

def record (ttl : Nat) (a : Family × Nat) : Bytes :=
  let (rtype, len) := match a.1 with
    | .v4 => (1, 4)
    | .v6 => (28, 16)
  [0xC0, 0x0C] ++ be16 rtype ++ be16 1 ++ be32 ttl ++ be16 len ++ octets len a.2

/-- `build_response`. -/
def buildResponse (q : Query) (rcode : Nat) (authoritative : Bool) (addrs : List (Family × Nat))
    (ttl : Nat) : Bytes :=
  let answers := addrs.filter q.wants
  let flags := 0x8000 ||| (q.flags &&& 0x7800) ||| (q.flags &&& 0x0100) ||| 0x0080 |||
    (rcode &&& 0x0F) ||| if authoritative then 0x0400 else 0
  let count := if answers.length < 65536 then answers.length else 0
  be16 q.id ++ be16 flags ++ be16 1 ++ be16 count ++ be16 0 ++ be16 0 ++ q.question ++
    answers.flatMap (record ttl)

/-! ## Numbers -/

theorem toNat_ofNat (n : Nat) : (UInt8.ofNat n).toNat = n % 256 := by simp

theorem num_append (a : Bytes) (b : UInt8) : num (a ++ [b]) = 256 * num a + b.toNat := by
  simp [num]

theorem num_be16 {n : Nat} (h : n < 65536) : num (be16 n) = n := by
  simp only [num, be16, List.foldl_cons, List.foldl_nil, toNat_ofNat]; omega

theorem num_be32 {n : Nat} (h : n < 2 ^ 32) : num (be32 n) = n := by
  simp only [num, be32, be16, List.cons_append, List.nil_append, List.foldl_cons, List.foldl_nil,
    toNat_ofNat]
  omega

theorem length_octets (n a : Nat) : (octets n a).length = n := by
  induction n generalizing a with
  | zero => rfl
  | succ n ih => simp [octets, ih]

theorem num_octets {n a : Nat} (h : a < 256 ^ n) : num (octets n a) = a := by
  induction n generalizing a with
  | zero => simp at h; subst h; rfl
  | succ n ih =>
    rw [octets, num_append, ih (by rw [Nat.pow_succ] at h; omega), toNat_ofNat]
    omega

/-! ## The name -/

/-- What `readName` accepts: the bytes before the rest say the same whatever comes
after them. -/
theorem readName_spec {b rest : Bytes} {ls : List Bytes} (h : readName b = some (ls, rest)) :
    ∃ c, b = c ++ rest ∧ (∀ s, readName (c ++ s) = some (ls, s)) ∧ ∀ s, skipName (c ++ s) = some s := by
  fun_induction readName b generalizing ls rest with
  | case1 => simp at h
  | case2 r =>
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨[0], rfl, by simp [readName], by simp [skipName]⟩
  | case3 => simp at h
  | case4 n r hn hbad ih =>
    obtain ⟨⟨ls', r'⟩, hr, heq⟩ := Option.map_eq_some_iff.mp h
    simp only [Prod.mk.injEq] at heq
    obtain ⟨rfl, rfl⟩ := heq
    obtain ⟨c, hc, h1, h2⟩ := ih hr
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or, Nat.not_le, Nat.not_lt] at hbad
    obtain ⟨⟨h64, hlen⟩, hdot⟩ := hbad
    have hl : (r.take n.toNat).length = n.toNat := by simp; omega
    have ht : ∀ s, (r.take n.toNat ++ (c ++ s)).take n.toNat = r.take n.toNat := fun s => by
      rw [List.take_append_of_le_length (by omega), List.take_of_length_le (by omega)]
    have hd : ∀ s, (r.take n.toNat ++ (c ++ s)).drop n.toNat = c ++ s := fun s => by
      rw [List.drop_append_of_le_length (by omega), List.drop_of_length_le (by omega),
        List.nil_append]
    refine ⟨n :: (r.take n.toNat ++ c), ?_, fun s => ?_, fun s => ?_⟩
    · rw [List.cons_append, List.append_assoc, ← hc, List.take_append_drop]
    · rw [List.cons_append, List.append_assoc, readName]
      simp only [hn, ↓reduceIte, ht, hd, h1, Option.map_some]
      rw [ite_eq_right]
      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or, Nat.not_le, Nat.not_lt,
        List.length_append]
      exact ⟨⟨h64, by omega⟩, hdot⟩
    · rw [List.cons_append, List.append_assoc, skipName]
      simp only [hn, ↓reduceIte, hd, h2]
      rw [ite_eq_right (Nat.not_le.mpr (by omega))]

/-- Labels as they come from the wire. -/
def Labels (ls : List Bytes) : Prop := ∀ l ∈ ls, l ≠ [] ∧ dot ∉ l

theorem readName_labels {b rest : Bytes} {ls : List Bytes} (h : readName b = some (ls, rest)) :
    Labels ls := by
  fun_induction readName b generalizing ls rest with
  | case1 => simp at h
  | case2 r => simp only [Option.some.injEq, Prod.mk.injEq] at h; simp [← h.1, Labels]
  | case3 => simp at h
  | case4 n r hn hbad ih =>
    obtain ⟨⟨ls', r'⟩, hr, heq⟩ := Option.map_eq_some_iff.mp h
    simp only [Prod.mk.injEq] at heq
    obtain ⟨rfl, rfl⟩ := heq
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or, Nat.not_le, Nat.not_lt,
      List.contains_iff_mem] at hbad
    have : n.toNat ≠ 0 := fun h0 => hn (UInt8.toNat_inj.mp (by simpa using h0))
    rintro l hl
    rcases List.mem_cons.mp hl with rfl | hl
    · refine ⟨fun h0 => ?_, hbad.2⟩
      have := congrArg List.length h0
      have := hbad.1.2
      simp only [List.length_take, List.length_nil] at *
      omega
    · exact ih hr l hl

theorem lower_dot {b : UInt8} : lower b = dot ↔ b = dot := by
  unfold lower dot
  constructor
  · intro h
    split at h
    · rename_i hr
      have h1 := UInt8.le_iff_toNat_le.mp hr.1
      have h2 := UInt8.le_iff_toNat_le.mp hr.2
      have h3 := congrArg UInt8.toNat h
      simp [UInt8.toNat_add] at h1 h2 h3
      omega
    · exact h
  · rintro rfl; decide

theorem split_dot {a a' b b' : Bytes} (h : dot ∉ a) (h' : dot ∉ a')
    (heq : a ++ dot :: b = a' ++ dot :: b') : a = a' ∧ b = b' := by
  induction a generalizing a' with
  | nil =>
    cases a' with
    | nil => simpa using heq
    | cons x xs => simp at heq; simp [heq.1] at h'
  | cons x xs ih =>
    cases a' with
    | nil => simp at heq; simp [heq.1] at h
    | cons y ys =>
      simp only [List.cons_append, List.cons.injEq, List.mem_cons, not_or] at heq h h'
      obtain ⟨h1, h2⟩ := ih h.2 h'.2 heq.2
      exact ⟨by rw [heq.1, h1], h2⟩

/-- **A name's text says which name it is**, up to upper and lower case: no two
names on the wire look the same to a rule. -/
theorem name_unique {ls ls' : List Bytes} (h : Labels ls) (h' : Labels ls')
    (heq : nameText ls = nameText ls') : ls.map (·.map lower) = ls'.map (·.map lower) := by
  have nodot : ∀ {l : Bytes}, dot ∉ l → dot ∉ l.map lower := fun hl hm => by
    obtain ⟨b, hb, hb'⟩ := List.mem_map.mp hm
    exact hl (lower_dot.mp hb' ▸ hb)
  induction ls generalizing ls' with
  | nil =>
    match ls' with
    | [] => rfl
    | [l] => simp [nameText] at heq; exact absurd heq (h' l (by simp)).1
    | l :: m :: ms => simp [nameText] at heq
  | cons l ls ih =>
    have hl := h l List.mem_cons_self
    have hls : Labels ls := fun x hx => h x (List.mem_cons_of_mem _ hx)
    match ls, ls' with
    | [], [] => simp [nameText] at heq; exact absurd heq hl.1
    | _ :: _, [] => simp [nameText] at heq
    | [], [l'] => simpa [nameText] using heq
    | [], l' :: m' :: ms' =>
      simp only [nameText] at heq
      exact absurd (heq ▸ by simp) (nodot hl.2)
    | m :: ms, [l'] =>
      simp only [nameText] at heq
      exact absurd (heq ▸ by simp) (nodot (h' l' (by simp)).2)
    | m :: ms, l' :: m' :: ms' =>
      simp only [nameText] at heq
      obtain ⟨h1, h2⟩ := split_dot (nodot hl.2) (nodot (h' l' (by simp)).2) heq
      have := ih hls (fun x hx => h' x (List.mem_cons_of_mem _ hx)) h2
      rw [List.map_cons, h1, this, List.map_cons (l := m' :: ms')]

/-! ## Queries and responses -/

theorem num_lt (b : Bytes) : num b < 256 ^ b.length := by
  suffices ∀ n, b.foldl (fun n b => 256 * n + b.toNat) n < 256 ^ b.length * (n + 1) by
    simpa only [num, Nat.zero_add, Nat.mul_one] using this 0
  induction b with
  | nil => simp
  | cons x xs ih =>
    intro n
    refine Nat.lt_of_lt_of_le (ih _) ?_
    show 256 ^ xs.length * (256 * n + x.toNat + 1) ≤ _
    rw [List.length_cons, Nat.pow_succ, Nat.mul_assoc]
    have := x.toNat_lt
    exact Nat.mul_le_mul_left _ (by omega)

/-- What is known of a query that was read: its question is a name's bytes and
four more. -/
theorem parseQuery_spec {b : Bytes} {q : Query} (h : parseQuery b = some q) :
    ∃ c t, q.question = c ++ t ∧ t.length = 4 ∧ q.id < 65536 ∧ Labels q.labels ∧
      q.qtype = num (t.take 2) ∧ q.qclass = num (t.drop 2) ∧
      (∀ s, readName (c ++ s) = some (q.labels, s)) ∧ (∀ s, skipName (c ++ s) = some s) ∧
      ∃ s, b.drop 12 = q.question ++ s := by
  unfold parseQuery at h
  simp only at h
  split at h
  · simp at h
  rename_i hb
  split at h
  · simp at h
  rename_i ls rest hr
  split at h
  · simp at h
  rename_i h4
  cases h
  obtain ⟨c, hc, h1, h2⟩ := readName_spec hr
  have hlen : b.length - 12 = c.length + rest.length := by
    have := congrArg List.length hc; simpa using this
  have hq : (b.drop 12).take (b.length - 12 - rest.length + 4) = c ++ rest.take 4 := by
    rw [hc, hlen, List.take_append]
    simp only [Nat.add_sub_cancel]
    rw [List.take_of_length_le (by omega)]
    congr 2; omega
  refine ⟨c, rest.take 4, hq, by simp; omega, ?_, readName_labels hr, ?_, ?_, h1, h2,
    rest.drop 4, ?_⟩
  · refine Nat.lt_of_lt_of_le (num_lt _) ?_
    exact Nat.le_trans (Nat.pow_le_pow_right (by omega) (List.length_take_le 2 b))
      (by decide : 256 ^ 2 ≤ 65536)
  · simp [List.take_take]
  · simp [List.drop_take]
  · rw [hq, List.append_assoc, List.take_append_drop, hc]

theorem length_record {ttl : Nat} {a : Family × Nat} :
    (record ttl a).length = 12 + (match a.1 with | .v4 => 4 | .v6 => 16) := by
  obtain ⟨f, a⟩ := a
  cases f <;> simp [record, be16, be32, length_octets]

/-- An address is one of its family. -/
def Fits (a : Family × Nat) : Prop := match a.1 with
  | .v4 => a.2 < 2 ^ 32
  | .v6 => a.2 < 2 ^ 128

theorem readAnswers_records {ttl : Nat} (ht : ttl < 2 ^ 32) {as : List (Family × Nat)}
    (h : ∀ a ∈ as, Fits a) :
    readAnswers as.length (as.flatMap (record ttl)) = as.map fun a => ⟨a.1, a.2, ttl⟩ := by
  induction as with
  | nil => rfl
  | cons a as ih =>
    have ha := h a List.mem_cons_self
    have ih := ih fun x hx => h x (List.mem_cons_of_mem _ hx)
    have httl := num_be32 ht
    obtain ⟨f, x⟩ := a
    cases f
    all_goals
      simp only [List.flatMap_cons, record, be32, be16, List.cons_append, List.nil_append,
        List.length_cons, readAnswers, List.map_cons] at httl ⊢
      rw [skipName]
      simp only [Fits] at ha
    · have h1 : num (octets 4 x) = x := num_octets (by omega)
      have hl := length_octets 4 x
      simp [num] at httl h1 ⊢
      simp [hl, httl, h1, ih]
    · have h1 : num (octets 16 x) = x := num_octets (by omega)
      have hl := length_octets 16 x
      simp [num] at httl h1 ⊢
      simp [hl, httl, h1, ih]

/-- **A response says what it was made of**: whoever reads it as ownlab does finds
the addresses of the type that was asked for, and no others. -/
theorem response_addresses {b : Bytes} {q : Query} (h : parseQuery b = some q) {rcode ttl : Nat}
    {aa : Bool} {addrs : List (Family × Nat)} (ht : ttl < 2 ^ 32) (ha : ∀ a ∈ addrs, Fits a)
    (hn : addrs.length < 65536) :
    answerAddresses (buildResponse q rcode aa addrs ttl) =
      (addrs.filter q.wants).map fun a => ⟨a.1, a.2, ttl⟩ := by
  obtain ⟨c, t, hq, h4, _, _, _, _, _, hskip, _⟩ := parseQuery_spec h
  have hlen : (addrs.filter q.wants).length < 65536 := Nat.lt_of_le_of_lt (List.length_filter_le ..) hn
  have hcount := num_be16 hlen
  have hone : num (be16 1) = 1 := by decide
  simp only [buildResponse, hlen, ↓reduceIte]
  simp only [be16, List.cons_append, List.nil_append] at hcount hone ⊢
  simp only [answerAddresses, List.length_cons, List.drop_succ_cons, List.drop_zero,
    List.take_succ_cons, List.take_zero, hone, hcount]
  rw [ite_eq_right (by omega)]
  simp only [skipQuestions, hq, List.append_assoc, hskip, Option.bind_some]
  rw [List.drop_append_of_le_length (by omega), List.drop_of_length_le (by omega),
    List.nil_append]
  exact readAnswers_records ht fun a h => ha a (List.mem_filter.mp h).1

theorem lower_small {x y : UInt8} (hy : y.toNat < 64) (h : lower x = lower y) : x = y := by
  have hly : lower y = y := by
    unfold lower
    rw [ite_eq_right]
    rintro ⟨h1, _⟩
    have := UInt8.le_iff_toNat_le.mp h1
    simp at this; omega
  rw [hly] at h
  unfold lower at h
  split at h
  · rename_i hr
    have h1 := UInt8.le_iff_toNat_le.mp hr.1
    have h2 := UInt8.le_iff_toNat_le.mp hr.2
    have h3 := congrArg UInt8.toNat h
    simp [UInt8.toNat_add] at h1 h2 h3
    omega
  · exact h

/-- Bytes that differ from a name's in case only are that name, but for case. -/
theorem readName_case {b rest : Bytes} {ls : List Bytes} (h : readName b = some (ls, rest))
    {b' : Bytes} (hb : b'.map lower = b.map lower) :
    ∃ ls' rest', readName b' = some (ls', rest') ∧ ls'.map (·.map lower) = ls.map (·.map lower) ∧
      rest'.map lower = rest.map lower := by
  fun_induction readName b generalizing ls rest b' with
  | case1 => simp at h
  | case2 r =>
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    match b', hb with
    | x :: xs, hb =>
      simp only [List.map_cons, List.cons.injEq] at hb
      obtain rfl := lower_small (by decide) hb.1
      exact ⟨[], xs, by simp [readName], rfl, hb.2⟩
  | case3 => simp at h
  | case4 n r hn hbad ih =>
    obtain ⟨⟨ls', r'⟩, hr, heq⟩ := Option.map_eq_some_iff.mp h
    simp only [Prod.mk.injEq] at heq
    obtain ⟨rfl, rfl⟩ := heq
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or, Nat.not_le, Nat.not_lt,
      List.contains_iff_mem] at hbad
    obtain ⟨⟨h64, hlen⟩, hdot⟩ := hbad
    match b', hb with
    | x :: xs, hb =>
      simp only [List.map_cons, List.cons.injEq] at hb
      obtain rfl := lower_small h64 hb.1
      have hl : xs.length = r.length := by simpa using congrArg List.length hb.2
      have htake : (xs.take x.toNat).map lower = (r.take x.toNat).map lower := by
        rw [List.map_take, List.map_take, hb.2]
      obtain ⟨ls'', rest'', h1, h2, h3⟩ := ih hr (b' := xs.drop x.toNat)
        (by rw [List.map_drop, List.map_drop, hb.2])
      refine ⟨xs.take x.toNat :: ls'', rest'', ?_, by simp [htake, h2], h3⟩
      rw [readName]
      simp only [hn, ↓reduceIte, h1, Option.map_some]
      rw [ite_eq_right]
      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or, Nat.not_le, Nat.not_lt,
        List.contains_iff_mem]
      refine ⟨⟨h64, by omega⟩, fun hm => hdot ?_⟩
      have : dot ∈ (r.take x.toNat).map lower :=
        htake ▸ List.mem_map.mpr ⟨dot, hm, by decide⟩
      obtain ⟨y, hy, hy'⟩ := List.mem_map.mp this
      exact lower_dot.mp hy' ▸ hy

/-- **What is taken for an answer repeats the question**: it carries the query's
ID, and asks for the same name. -/
theorem response_matches {b r : Bytes} {q : Query} (h : parseQuery b = some q)
    (hr : isResponseTo q r = true) :
    num (r.take 2) = q.id ∧ ∃ ls rest, readName (r.drop 12) = some (ls, rest) ∧
      ls.map (·.map lower) = q.labels.map (·.map lower) := by
  obtain ⟨c, t, hq, h4, hid, _, _, _, hname, _, _⟩ := parseQuery_spec h
  simp only [isResponseTo, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hr
  obtain ⟨⟨⟨⟨hlen, hr1⟩, _⟩, _⟩, hr2⟩ := hr
  refine ⟨by rw [hr1, num_be16 hid], ?_⟩
  obtain ⟨ls, rest, h1, h2, _⟩ := readName_case (hname t)
    (b' := (r.drop 12).take q.question.length) (by rw [hr2, hq])
  obtain ⟨c', hc', h1', _⟩ := readName_spec h1
  refine ⟨ls, rest ++ (r.drop 12).drop q.question.length, ?_, h2⟩
  rw [← h1', ← List.append_assoc, ← hc', List.take_append_drop]

/-! ## Held packets -/

/-- A connection someone wants (`Flow`): source, destination, protocol, port. -/
structure Flow where
  src : Nat
  dst : Nat
  proto : Firewall.Proto
  port : Nat
  deriving DecidableEq, Repr

/-- `Flow::of`. -/
def flowOf (p : Bytes) : Option Flow :=
  if p.length < 44 || (p.getD 0 0).toNat / 16 ≠ 6 then none else
  let proto : Option Firewall.Proto := match (p.getD 6 0).toNat with
    | 6 => some .tcp
    | 17 => some .udp
    | _ => none
  proto.map fun proto =>
    ⟨num ((p.drop 8).take 16), num ((p.drop 24).take 16), proto, num ((p.drop 42).take 2)⟩

/-- An IPv6 packet: traffic class and flow label, length, next header, hop limit,
addresses, ports, and the rest. -/
def packet (a b c : UInt8) (len next hops src dst sport dport : Nat) (rest : Bytes) : Bytes :=
  [UInt8.ofNat (96 + a.toNat % 16), b, c] ++ [0] ++ be16 len ++
    [UInt8.ofNat next, UInt8.ofNat hops] ++ octets 16 src ++ octets 16 dst ++ be16 sport ++
    be16 dport ++ rest

/-- **The tailnet's policy is asked about the packet's own ends**, and about TCP
and UDP only. -/
theorem flowOf_packet {a b c : UInt8} {len next hops src dst sport dport : Nat} {rest : Bytes}
    (hn : next < 256) (hs : src < 2 ^ 128) (hd : dst < 2 ^ 128) (hp : dport < 65536) :
    flowOf (packet a b c len next hops src dst sport dport rest) =
      if next = 6 then some ⟨src, dst, .tcp, dport⟩
      else if next = 17 then some ⟨src, dst, .udp, dport⟩ else none := by
  have h1 : num (octets 16 src) = src := num_octets (by omega)
  have h2 : num (octets 16 dst) = dst := num_octets (by omega)
  have h3 := num_be16 hp
  have l1 := length_octets 16 src
  have l2 := length_octets 16 dst
  have e : packet a b c len next hops src dst sport dport rest =
      ([UInt8.ofNat (96 + a.toNat % 16), b, c, 0] ++ be16 len ++
        [UInt8.ofNat next, UInt8.ofNat hops]) ++
      (octets 16 src ++ (octets 16 dst ++ (be16 sport ++ (be16 dport ++ rest)))) := by
    simp [packet]
  have g0 : (packet a b c len next hops src dst sport dport rest).getD 0 0 =
      UInt8.ofNat (96 + a.toNat % 16) := rfl
  have g6 : (packet a b c len next hops src dst sport dport rest).getD 6 0 = UInt8.ofNat next := rfl
  have t1 : ((packet a b c len next hops src dst sport dport rest).drop 8).take 16 =
      octets 16 src := by
    rw [e, List.drop_left' (by simp [be16]), List.take_left' l1]
  have t2 : ((packet a b c len next hops src dst sport dport rest).drop 24).take 16 =
      octets 16 dst := by
    rw [e, ← List.append_assoc, List.drop_left' (by simp [be16, l1]), List.take_left' l2]
  have t3 : ((packet a b c len next hops src dst sport dport rest).drop 42).take 2 = be16 dport := by
    rw [e, ← List.append_assoc, ← List.append_assoc, ← List.append_assoc,
      List.drop_left' (by simp [be16, l1, l2]), List.take_left' (by simp [be16])]
  have hlen : 44 ≤ (packet a b c len next hops src dst sport dport rest).length := by
    rw [e]; simp [be16, l1, l2]; omega
  unfold flowOf
  rw [g0, g6, t1, t2, t3, h1, h2, h3, toNat_ofNat, toNat_ofNat, Nat.mod_eq_of_lt hn]
  rw [ite_eq_right (by simp; omega)]
  by_cases h6 : next = 6
  · subst h6; rfl
  · by_cases h17 : next = 17
    · subst h17; rfl
    · simp [h6, h17]

end Ownlab.Dns
