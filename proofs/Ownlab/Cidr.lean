/-!
# Address ranges

An address is its bits, most significant first, and a CIDR range is a prefix of
them: `10.0.0.0/8` is the eight bits of `10`. "Contains", for addresses and for
ranges alike, is then being a prefix of.
-/

namespace Ownlab

abbrev Bits := List Bool

namespace Bits

/-- The number the bits spell. -/
def val : Bits → Nat
  | [] => 0
  | b :: bs => b.toNat * 2 ^ bs.length + val bs

/-- The low `w` bits of `n`. -/
def ofNat : Nat → Nat → Bits
  | 0, _ => []
  | w + 1, n => (n / 2 ^ w % 2 == 1) :: ofNat w n

theorem val_lt (bs : Bits) : bs.val < 2 ^ bs.length := by
  induction bs with
  | nil => simp [val]
  | cons b bs ih =>
    have : 2 ^ (bs.length + 1) = 2 * 2 ^ bs.length := by rw [Nat.pow_succ, Nat.mul_comm]
    cases b <;> simp [val] <;> omega

@[simp] theorem length_ofNat (w n : Nat) : (ofNat w n).length = w := by
  induction w with
  | zero => rfl
  | succ w ih => simp [ofNat, ih]

theorem val_ofNat (w n : Nat) : (ofNat w n).val = n % 2 ^ w := by
  induction w with
  | zero => simp [ofNat, val, Nat.mod_one]
  | succ w ih =>
    have h : n % 2 ^ (w + 1) = n % 2 ^ w + 2 ^ w * (n / 2 ^ w % 2) := by
      rw [Nat.pow_succ, Nat.mod_mul]
    have : n / 2 ^ w % 2 = 0 ∨ n / 2 ^ w % 2 = 1 := by omega
    rcases this with h0 | h1
    · simp [ofNat, val, ih, h, h0]
    · simp [ofNat, val, ih, h, h1, Nat.add_comm]

theorem val_ofNat_of_lt {w n : Nat} (h : n < 2 ^ w) : (ofNat w n).val = n := by
  rw [val_ofNat, Nat.mod_eq_of_lt h]

theorem val_inj : ∀ {x y : Bits}, x.length = y.length → x.val = y.val → x = y
  | [], [], _, _ => rfl
  | b :: x, c :: y, hl, hv => by
    have hl' : x.length = y.length := by simpa using hl
    have hx := val_lt x
    have hy := val_lt y
    rw [← hl'] at hy
    simp only [val, ← hl'] at hv
    cases b <;> cases c <;> simp at hv
    · exact congrArg _ (val_inj hl' hv)
    · omega
    · omega
    · exact congrArg _ (val_inj hl' (by omega))

end Bits

/-- A range: the bits its addresses start with. -/
abbrev Cidr := Bits

namespace Cidr

/-- `a/len` over `w`-bit addresses. -/
def ofNat (w a len : Nat) : Cidr := (Bits.ofNat w a).take len

theorem length_ofNat_le (w a len : Nat) : (ofNat w a len).length ≤ w := by
  simp only [ofNat, List.length_take, Bits.length_ofNat]; omega

/-- Its first address (`network()`), as a number. -/
def lo (w : Nat) (p : Cidr) : Nat := Bits.val (p ++ List.replicate (w - p.length) false)

/-- Its last address (`broadcast()`), as a number. -/
def hi (w : Nat) (p : Cidr) : Nat := Bits.val (p ++ List.replicate (w - p.length) true)

/-- Whether `p` contains the address or range `x`. -/
def contains (p x : Bits) : Bool := p.isPrefixOf x

@[simp] theorem contains_iff {p x : Bits} : contains p x = true ↔ p <+: x :=
  List.isPrefixOf_iff_prefix

theorem val_zeros (n : Nat) : Bits.val (List.replicate n false) = 0 := by
  induction n with
  | zero => rfl
  | succ n ih => simp [List.replicate_succ, Bits.val, ih]

theorem val_ones (n : Nat) : Bits.val (List.replicate n true) = 2 ^ n - 1 := by
  induction n with
  | zero => rfl
  | succ n ih =>
    have : 0 < 2 ^ n := Nat.two_pow_pos n
    simp [List.replicate_succ, Bits.val, ih, Nat.pow_succ]
    omega

theorem lo_cons (w : Nat) (b : Bool) (p : Cidr) :
    lo (w + 1) (b :: p) = b.toNat * 2 ^ (p.length + (w - p.length)) + lo w p := by
  simp [lo, Bits.val]

theorem hi_cons (w : Nat) (b : Bool) (p : Cidr) :
    hi (w + 1) (b :: p) = b.toNat * 2 ^ (p.length + (w - p.length)) + hi w p := by
  simp [hi, Bits.val]

theorem hi_lt {w : Nat} {p : Cidr} (h : p.length ≤ w) : hi w p < 2 ^ w := by
  have := Bits.val_lt (p ++ List.replicate (w - p.length) true)
  simp only [List.length_append, List.length_replicate] at this
  rwa [Nat.add_sub_cancel' h] at this

theorem lo_le_hi (w : Nat) (p : Cidr) : lo w p ≤ hi w p := by
  unfold lo hi
  induction p generalizing w with
  | nil => simp [val_zeros]
  | cons b p ih =>
    have := ih (w - 1)
    have e : w - (p.length + 1) = w - 1 - p.length := by omega
    simp only [List.cons_append, List.length_cons, Bits.val, List.length_append,
      List.length_replicate, e]
    omega

/-- **A range is the interval from its network to its broadcast address.** This is
what lets the firewall hand ranges to the kernel as pairs of addresses. -/
theorem prefix_iff_interval {w : Nat} {p : Cidr} {x : Bits}
    (hx : x.length = w) (hp : p.length ≤ w) :
    p <+: x ↔ lo w p ≤ x.val ∧ x.val ≤ hi w p := by
  induction p generalizing w x with
  | nil =>
    have := Bits.val_lt x
    simp [lo, hi, val_zeros, val_ones]
    subst hx
    omega
  | cons b p ih =>
    cases x with
    | nil => simp at hx; subst hx; simp at hp
    | cons c x =>
      obtain ⟨w, rfl⟩ : ∃ w', w = w' + 1 := ⟨x.length, by simpa using hx.symm⟩
      have hx' : x.length = w := by simpa using hx
      have hp' : p.length ≤ w := by simpa using hp
      have key := ih hx' hp'
      have h1 := Bits.val_lt x
      have h2 := hi_lt hp'
      have h3 := lo_le_hi w p
      rw [hx'] at h1
      rw [lo_cons, hi_cons, Nat.add_sub_cancel' hp', List.cons_prefix_cons]
      simp only [Bits.val, hx']
      cases b <;> cases c <;> simp [key] <;> omega

/-- Two ranges that share an address are nested. -/
theorem nested {p q x : Bits} (hp : p <+: x) (hq : q <+: x) : p <+: q ∨ q <+: p :=
  List.prefix_or_prefix_of_prefix hp hq

/-- Ranges overlap if they share an address. -/
def Overlap (w : Nat) (p q : Cidr) : Prop := ∃ x : Bits, x.length = w ∧ p <+: x ∧ q <+: x

theorem overlap_iff {w : Nat} {p q : Cidr} (hp : p.length ≤ w) (hq : q.length ≤ w) :
    Overlap w p q ↔ p <+: q ∨ q <+: p := by
  constructor
  · rintro ⟨x, _, h1, h2⟩
    exact nested h1 h2
  · have pad (r : Bits) (hr : r.length ≤ w) :
        (r ++ List.replicate (w - r.length) false).length = w := by simp; omega
    rintro (h | h)
    · exact ⟨_, pad q hq, h.trans (List.prefix_append ..), List.prefix_append ..⟩
    · exact ⟨_, pad p hp, List.prefix_append .., h.trans (List.prefix_append ..)⟩

/-! ## The public part of a range (`public_part`, `public_part6`) -/

/-- The loop of `public_part`: `fuel` is how many bits `r` is short of an
address, so it is the times a range can be halved. The Rust code keeps a stack
and sorts what comes out; this returns the same ranges in address order. -/
def split (nonPublic : List Cidr) : Nat → Cidr → List Cidr
  | 0, r => if nonPublic.any (contains · r) then [] else [r]
  | k + 1, r =>
    if nonPublic.any (contains · r) then []
    else if nonPublic.any (contains r ·) then
      split nonPublic k (r ++ [false]) ++ split nonPublic k (r ++ [true])
    else [r]

def publicPart (nonPublic : List Cidr) (w : Nat) (r : Cidr) : List Cidr :=
  if nonPublic.any (contains · r) then [r] else split nonPublic (w - r.length) r

theorem snoc_prefix_iff {r x : Bits} (h : r.length < x.length) :
    r <+: x ↔ (r ++ [false]) <+: x ∨ (r ++ [true]) <+: x := by
  constructor
  · rintro ⟨t, rfl⟩
    match t, h with
    | [], h => simp at h
    | b :: t, _ =>
      cases b
      · exact .inl ⟨t, by simp⟩
      · exact .inr ⟨t, by simp⟩
  · rintro (h | h) <;> exact (List.prefix_append ..).trans h

theorem mem_split {np : List Cidr} {w k : Nat} {r x : Bits}
    (hnp : ∀ n ∈ np, n.length ≤ w) (hk : r.length + k = w) (hx : x.length = w) :
    (∃ q ∈ split np k r, q <+: x) ↔ r <+: x ∧ ∀ n ∈ np, ¬ n <+: x := by
  -- Of a range without a non-public part inside or around it, all is public.
  have whole {r : Bits} (h1 : ∀ n ∈ np, ¬ n <+: r) (h2 : ∀ n ∈ np, ¬ r <+: n) :
      r <+: x ↔ r <+: x ∧ ∀ n ∈ np, ¬ n <+: x :=
    ⟨fun h => ⟨h, fun n hn hnx => (nested h hnx).elim (h2 n hn) (h1 n hn)⟩, And.left⟩
  have none_left {r : Bits} (h : ∃ n ∈ np, n <+: r) :
      ¬ (r <+: x ∧ ∀ n ∈ np, ¬ n <+: x) := by
    obtain ⟨n, hn, hnr⟩ := h
    exact fun ⟨hr, hall⟩ => hall n hn (hnr.trans hr)
  induction k generalizing r with
  | zero =>
    unfold split
    split
    · rename_i h
      simp only [List.any_eq_true, contains_iff] at h
      simpa using none_left h
    · rename_i h
      simp only [List.any_eq_true, contains_iff, not_exists, not_and] at h
      simp only [List.mem_singleton, exists_eq_left]
      refine whole h fun n hn hrn => h n hn ?_
      have : r = n := hrn.eq_of_length_le (by have := hnp n hn; omega)
      exact this ▸ List.prefix_refl r
  | succ k ih =>
    unfold split
    split
    · rename_i h
      simp only [List.any_eq_true, contains_iff] at h
      simpa using none_left h
    split
    · rw [snoc_prefix_iff (by omega)]
      have h0 := ih (r := r ++ [false]) (by simp; omega)
      have h1 := ih (r := r ++ [true]) (by simp; omega)
      simp only [List.mem_append, or_and_right, exists_or, h0, h1]
    · rename_i h h'
      simp only [List.any_eq_true, contains_iff, not_exists, not_and] at h h'
      simp only [List.mem_singleton, exists_eq_left]
      exact whole h h'

theorem split_inside {np : List Cidr} {k : Nat} {r q : Bits} (h : q ∈ split np k r) :
    r <+: q := by
  induction k generalizing r with
  | zero => unfold split at h; split at h <;> simp_all
  | succ k ih =>
    unfold split at h
    split at h
    · simp at h
    split at h
    · rcases List.mem_append.mp h with h | h <;> exact (List.prefix_append ..).trans (ih h)
    · simp_all

theorem split_length {np : List Cidr} {k : Nat} {r q : Bits} (h : q ∈ split np k r) :
    q.length ≤ r.length + k := by
  induction k generalizing r with
  | zero => unfold split at h; split at h <;> simp_all
  | succ k ih =>
    unfold split at h
    split at h
    · simp at h
    split at h
    · rcases List.mem_append.mp h with h | h <;> · have := ih h; simp at this; omega
    · simp_all

/-- **A range that isn't inside a non-public one loses exactly its non-public
addresses.** -/
theorem publicPart_public {np : List Cidr} {w : Nat} {r x : Bits}
    (hnp : ∀ n ∈ np, n.length ≤ w) (hr : r.length ≤ w) (hx : x.length = w)
    (h : ∀ n ∈ np, ¬ n <+: r) :
    (∃ q ∈ publicPart np w r, q <+: x) ↔ r <+: x ∧ ∀ n ∈ np, ¬ n <+: x := by
  unfold publicPart
  rw [ite_eq_right (by simpa using h)]
  exact mem_split hnp (by omega) hx

/-- **A range inside a non-public one was asked for by name, and is kept.** -/
theorem publicPart_explicit {np : List Cidr} {w : Nat} {r : Bits}
    (h : ∃ n ∈ np, n <+: r) : publicPart np w r = [r] := by
  unfold publicPart
  rw [ite_eq_left (by simpa using h)]

theorem publicPart_inside {np : List Cidr} {w : Nat} {r q : Bits}
    (h : q ∈ publicPart np w r) : r <+: q := by
  unfold publicPart at h
  split at h
  · simp_all
  · exact split_inside h

theorem publicPart_length {np : List Cidr} {w : Nat} {r q : Bits} (hr : r.length ≤ w)
    (h : q ∈ publicPart np w r) : q.length ≤ w := by
  unfold publicPart at h
  split at h
  · simp_all
  · have := split_length h; omega

/-- The parts of one range never overlap. -/
theorem publicPart_disjoint (np : List Cidr) (w : Nat) (r : Cidr) :
    (publicPart np w r).Pairwise fun p q => ¬ p <+: q ∧ ¬ q <+: p := by
  have halves {r p q : Bits} (hp : (r ++ [false]) <+: p) (hq : (r ++ [true]) <+: q) :
      ¬ p <+: q ∧ ¬ q <+: p := by
    have no {x : Bits} (h0 : (r ++ [false]) <+: x) (h1 : (r ++ [true]) <+: x) : False := by
      have := (nested h0 h1).elim (·.eq_of_length (by simp)) (·.eq_of_length (by simp) |>.symm)
      simp at this
    exact ⟨fun h => no (hp.trans h) hq, fun h => no hp (hq.trans h)⟩
  have go (k : Nat) (r : Cidr) :
      (split np k r).Pairwise fun p q => ¬ p <+: q ∧ ¬ q <+: p := by
    induction k generalizing r with
    | zero => unfold split; split <;> simp
    | succ k ih =>
      unfold split
      split
      · simp
      split
      · exact List.pairwise_append.mpr
          ⟨ih _, ih _, fun p hp q hq => halves (split_inside hp) (split_inside hq)⟩
      · simp
  unfold publicPart
  split
  · simp
  · exact go ..

end Cidr
end Ownlab
