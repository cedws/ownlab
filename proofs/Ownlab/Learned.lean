import Ownlab.FirewallSets

/-!
# Addresses learned from DNS (`learn` and `forget` in `ownlab-net/src/firewall.rs`)

A hostname rule opens the addresses its names resolve to. Whoever runs a name's
DNS picks them, so these must never lead into the host's networks. Times are in
milliseconds.
-/

namespace Ownlab.Learned

open Firewall (Public Answer InRanges nonPublic nonPublic6)

instance : Decidable (InRanges w nets a) := by unfold InRanges; infer_instance

/-- `is_public`. -/
instance : Decidable (Public f a) := by unfold Public; cases f <;> infer_instance

/-- An answer an instance got, and until when it counts. -/
structure Entry where
  src : Nat
  family : Nft.Family
  dst : Nat
  name : List Char
  expires : Nat
  deriving DecidableEq, Repr

def Entry.key (e : Entry) : Nat × Nft.Family × Nat × List Char := (e.src, e.family, e.dst, e.name)

/-- What the firewall makes of it at a time. -/
def Entry.answer (now : Nat) (e : Entry) : Answer :=
  ⟨e.src, e.family, e.dst, e.name, e.expires - now⟩

/-- An address in an answer, and its TTL in seconds. -/
structure Record where
  family : Nft.Family
  dst : Nat
  ttl : Nat
  deriving DecidableEq, Repr

/-- `learned_ttl`. -/
def lifetime (ttl : Nat) : Nat := 1000 * (max 60 (min ttl 86400) + 30)

def insert (e : Entry) : List Entry → List Entry
  | [] => [e]
  | x :: xs => if x.key = e.key then { x with expires := max x.expires e.expires } :: xs
    else x :: insert e xs

/-- `src` asked for `name` and was told `records`. -/
structure Event where
  now : Nat
  src : Nat
  name : List Char
  records : List Record
  deriving DecidableEq, Repr

def Event.entry (v : Event) (r : Record) : Entry :=
  ⟨v.src, r.family, r.dst, v.name, v.now + lifetime r.ttl⟩

/-- `learn`. -/
def learn (limit : Nat) (v : Event) (known : List Entry) : List Entry :=
  let addrs := v.records.filter fun r => decide (Public r.family r.dst)
  if addrs.isEmpty then known else
  let all := addrs.foldl (fun es r => insert (v.entry r) es)
    (known.filter fun e => decide (v.now < e.expires))
  if limit < all.length then
    (all.mergeSort fun a b => decide (b.expires ≤ a.expires)).take limit
  else all

/-- `forget`. -/
def forget (now : Nat) (srcs : List Nat) (known : List Entry) : List Entry :=
  known.filter fun e => decide (now < e.expires) && srcs.contains e.src

/-- What was known, or some event told. -/
def From (log : List Event) (e : Entry) : Prop :=
  ∃ v ∈ log, ∃ r ∈ v.records, Public r.family r.dst ∧ e = v.entry r

theorem From.mono {log : List Event} {v : Event} {e : Entry} (h : From log e) : From (v :: log) e :=
  have ⟨v', hv, r⟩ := h
  ⟨v', List.mem_cons_of_mem _ hv, r⟩

theorem mem_insert {e x : Entry} {es : List Entry} (h : x ∈ insert e es) : x = e ∨ x ∈ es := by
  induction es with
  | nil => simpa [insert] using h
  | cons y ys ih =>
    unfold insert at h
    split at h
    · rename_i hk
      rcases List.mem_cons.mp h with rfl | h
      · -- The later of the two times: it is one of them.
        obtain ⟨_, _, _, _, t⟩ := y
        obtain ⟨_, _, _, _, t'⟩ := e
        simp only [Entry.key, Prod.mk.injEq] at hk
        obtain ⟨rfl, rfl, rfl, rfl⟩ := hk
        rcases Nat.le_total t t' with ht | ht
        · left; simp [Nat.max_eq_right ht]
        · right; simp [Nat.max_eq_left ht]
      · exact .inr (List.mem_cons_of_mem _ h)
    · rcases List.mem_cons.mp h with rfl | h
      · exact .inr List.mem_cons_self
      · exact (ih h).imp_right (List.mem_cons_of_mem _)

theorem mem_learn {limit : Nat} {v : Event} {known : List Entry} {e : Entry}
    (h : e ∈ learn limit v known) :
    e ∈ known ∨ ∃ r ∈ v.records, Public r.family r.dst ∧ e = v.entry r := by
  have fold : ∀ (rs : List Record) (es : List Entry),
      e ∈ rs.foldl (fun es r => insert (v.entry r) es) es → e ∈ es ∨ ∃ r ∈ rs, e = v.entry r := by
    intro rs
    induction rs with
    | nil => exact fun _ h => .inl h
    | cons r rs ih =>
      intro es h
      rcases ih _ h with h | ⟨r', hr', h⟩
      · exact (mem_insert h).symm.imp_right fun h => ⟨r, List.mem_cons_self, h⟩
      · exact .inr ⟨r', List.mem_cons_of_mem _ hr', h⟩
  unfold learn at h
  simp only at h
  split at h
  · exact .inl h
  · have h : e ∈ (v.records.filter fun r => decide (Public r.family r.dst)).foldl
        (fun es r => insert (v.entry r) es)
        (known.filter fun e => decide (v.now < e.expires)) := by
      split at h
      · exact List.mem_mergeSort.mp (List.mem_of_mem_take h)
      · exact h
    rcases fold _ _ h with h | ⟨r, hr, h⟩
    · exact .inl (List.mem_filter.mp h).1
    · obtain ⟨hr, hp⟩ := List.mem_filter.mp hr
      exact .inr ⟨r, hr, of_decide_eq_true hp, h⟩

/-- What the daemon knows and what the kernel was told of it, after some answers.
An answer adds to the kernel's sets; loading a ruleset replaces them. -/
inductive Reachable (limit : Nat) : List Event → List Entry → List Entry → Prop
  | start : Reachable limit [] [] []
  | learn {log known kernel} (v : Event) (told : List Entry) :
    Reachable limit log known kernel → told ⊆ learn limit v known →
      Reachable limit (v :: log) (learn limit v known) (told ++ kernel)
  | load {log known kernel} (now : Nat) (srcs : List Nat) :
    Reachable limit log known kernel →
      Reachable limit log (forget now srcs known) (forget now srcs known)

theorem reachable_from {limit : Nat} {log : List Event} {known kernel : List Entry}
    (h : Reachable limit log known kernel) :
    (∀ e ∈ known, From log e) ∧ ∀ e ∈ kernel, From log e := by
  induction h with
  | start => simp
  | learn v told _ htold ih =>
    have hl : ∀ e ∈ Learned.learn limit v _, From (v :: _) e := fun e he => by
      rcases mem_learn he with h | ⟨r, hr, hp, h⟩
      · exact (ih.1 e h).mono
      · exact ⟨v, List.mem_cons_self, r, hr, hp, h⟩
    refine ⟨hl, fun e he => ?_⟩
    rcases List.mem_append.mp he with h | h
    · exact hl e (htold h)
    · exact (ih.2 e h).mono
  | load now srcs _ ih =>
    exact ⟨fun e he => ih.1 e (List.mem_filter.mp he).1, fun e he => ih.1 e (List.mem_filter.mp he).1⟩

/-- **The firewall only ever opens public addresses that the instance itself was
told**, for the name it asked for, and for no longer than the answer says (or a
minute, for shorter ones; and 30 seconds of grace). -/
theorem opened {limit : Nat} {log : List Event} {known kernel : List Entry}
    (h : Reachable limit log known kernel) {now : Nat} {a : Answer}
    (ha : a ∈ kernel.map (Entry.answer now)) :
    Public a.family a.dst ∧ ∃ v ∈ log, v.src = a.src ∧ v.name = a.name ∧
      ∃ r ∈ v.records, r.family = a.family ∧ r.dst = a.dst ∧
        a.left = v.now + lifetime r.ttl - now := by
  obtain ⟨e, he, rfl⟩ := List.mem_map.mp ha
  obtain ⟨v, hv, r, hr, hp, rfl⟩ := (reachable_from h).2 e he
  exact ⟨hp, v, hv, rfl, rfl, r, hr, rfl, rfl, rfl⟩

/-- **No more than the limit is remembered.** -/
theorem bounded {limit : Nat} {log : List Event} {known kernel : List Entry}
    (h : Reachable limit log known kernel) : known.length ≤ limit := by
  induction h with
  | start => simp
  | learn v _ _ _ ih =>
    unfold Learned.learn
    simp only
    split
    · exact ih
    · split
      · simp only [List.length_take]; omega
      · omega
  | load _ _ _ ih => exact Nat.le_trans (List.length_filter_le ..) ih

end Ownlab.Learned
