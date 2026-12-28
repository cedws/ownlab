import Ownlab.Cidr

/-!
# Address management (`ownlab-net/src/ipam.rs`)

That instances' addresses are their own is what everything about source
addresses rests on. IPv4 subnets are given by their first address and prefix
length here, which is how `ipnet` counts through them.
-/

namespace Ownlab.Ipam

/-- How many addresses a /`len` has. -/
def size (len : Nat) : Nat := 2 ^ (32 - len)

/-- `Ipv4Net::hosts`: all addresses of a /31 or /32, else all but the first and
last. -/
def hosts (base len : Nat) : List Nat :=
  if len < 31 then List.range' (base + 1) (size len - 2) else List.range' base (size len)

def gateway (base len : Nat) : Nat := (hosts base len).head?.getD base

/-- `capacity`. -/
def capacity (len : Nat) : Nat :=
  (if len = 32 then 1 else if len = 31 then 2 else size len - 2) - 1

/-- `allocate`. -/
def allocate (base len : Nat) (used : List Nat) : Option Nat :=
  (hosts base len).find? fun h => h != gateway base len && !used.contains h

/-- An address instances may have. -/
def Usable (base len a : Nat) : Prop := a ∈ hosts base len ∧ a ≠ gateway base len

theorem size_pos (len : Nat) : 0 < size len := Nat.two_pow_pos _

theorem size_ge {len : Nat} (h : len < 31) : 4 ≤ size len := by
  have : 2 ^ 2 ≤ 2 ^ (32 - len) := Nat.pow_le_pow_right (by omega) (by omega)
  simpa [size] using this

/-- **An allocated address is a free one of the subnet**, not the gateway's. -/
theorem allocate_sound {base len a : Nat} {used : List Nat}
    (h : allocate base len used = some a) : Usable base len a ∧ a ∉ used := by
  have h1 := List.find?_some h
  have h2 := List.mem_of_find?_eq_some h
  simp only [Bool.and_eq_true, bne_iff_ne, ne_eq, Bool.not_eq_true', ← Bool.not_eq_true,
    List.contains_iff_mem] at h1
  exact ⟨⟨h2, h1.1⟩, h1.2⟩

/-- **Allocation fails only when every address is taken.** -/
theorem allocate_none {base len : Nat} {used : List Nat} :
    allocate base len used = none ↔ ∀ a, Usable base len a → a ∈ used := by
  simp only [allocate, List.find?_eq_none, Usable, Bool.and_eq_true, bne_iff_ne, ne_eq,
    Bool.not_eq_true', ← Bool.not_eq_true, List.contains_iff_mem]
  grind

theorem hosts_inside {base len a : Nat} (h : a ∈ hosts base len) :
    base ≤ a ∧ a < base + size len := by
  unfold hosts at h
  split at h
  · have := size_ge ‹_›
    simp only [List.mem_range'_1] at h; omega
  · simpa only [List.mem_range'_1] using h

/-- Neither the network's address nor the broadcast address is given out. -/
theorem usable_not_ends {base len a : Nat} (hl : len < 31) (h : Usable base len a) :
    a ≠ base ∧ a ≠ base + size len - 1 := by
  have h := h.1
  have := size_ge hl
  simp only [hosts, hl, ↓reduceIte, List.mem_range'_1] at h
  omega

/-- **`capacity` is how many addresses can be allocated.** -/
theorem capacity_correct {base len : Nat} (hl : len ≤ 32) :
    ((hosts base len).filter (· != gateway base len)).length = capacity len := by
  -- The gateway is the first host, and only that.
  have key : ∀ s n, 0 < n →
      ((List.range' s n).filter (· != (List.range' s n).head?.getD base)).length = n - 1 := by
    intro s n hn
    obtain ⟨n, rfl⟩ : ∃ m, n = m + 1 := ⟨n - 1, by omega⟩
    simp only [List.range'_succ, List.head?_cons, Option.getD_some, List.filter_cons, bne_self_eq_false,
      Bool.false_eq_true, ↓reduceIte, Nat.add_sub_cancel]
    rw [List.filter_eq_self.mpr]
    · simp
    · intro a ha
      simp only [List.mem_range'_1] at ha
      simp only [bne_iff_ne, ne_eq]; omega
  unfold gateway capacity
  by_cases h : len < 31
  · have := size_ge h
    simp only [hosts, h, ↓reduceIte]
    rw [key _ _ (by omega), ite_eq_right (by omega), ite_eq_right (by omega)]
  · have h' : len = 31 ∨ len = 32 := by omega
    simp only [hosts, h, ↓reduceIte]
    rw [key _ _ (size_pos _)]
    rcases h' with rfl | rfl <;> simp [size]

/-! ## Subnets -/

/-- The ranges of length `len` in `pool`, in order (`subnets`). -/
def subnets (pool : Cidr) (len : Nat) : List Cidr :=
  (List.range (2 ^ (len - pool.length))).map fun i => pool ++ Bits.ofNat (len - pool.length) i

/-- The first address of a range (`network()`), as bits. -/
def first (w : Nat) (p : Cidr) : Bits := p ++ List.replicate (w - p.length) false

/-- `allocate_subnet`. -/
def allocateSubnet (pool : Cidr) (taken : List Cidr) : Option Cidr :=
  (subnets pool 24).find? fun c =>
    !taken.any fun t => Cidr.contains t (first 32 c) || Cidr.contains c (first 32 t)

/-- `allocate_subnet6`, but for the check that the prefix is long enough. -/
def allocateSubnet6 (pool : Cidr) (taken : List Cidr) : Option Cidr :=
  ((subnets pool 64).drop 1).find? fun c =>
    !taken.any fun t => Cidr.contains t c || Cidr.contains c t

theorem mem_subnets {pool c : Cidr} {len : Nat} (hp : pool.length ≤ len) :
    c ∈ subnets pool len → pool <+: c ∧ c.length = len := by
  simp only [subnets, List.mem_map]
  rintro ⟨i, _, rfl⟩
  exact ⟨List.prefix_append .., by simp; omega⟩

/-- **A new network's subnet is in the pool, and shares no address with one that
is taken.** -/
theorem allocateSubnet_sound {pool c : Cidr} {taken : List Cidr} (hp : pool.length ≤ 24)
    (ht : ∀ t ∈ taken, t.length ≤ 32) (h : allocateSubnet pool taken = some c) :
    pool <+: c ∧ c.length = 24 ∧ ∀ t ∈ taken, ¬ Cidr.Overlap 32 c t := by
  have h1 := List.find?_some h
  obtain ⟨hpc, hlen⟩ := mem_subnets hp (List.mem_of_find?_eq_some h)
  refine ⟨hpc, hlen, fun t htm hov => ?_⟩
  simp only [Bool.not_eq_true', List.any_eq_false, Bool.or_eq_true, Cidr.contains_iff, not_or]
    at h1
  have := h1 t htm
  rcases (Cidr.overlap_iff (by omega) (ht t htm)).mp hov with h' | h'
  · exact this.2 (h'.trans (List.prefix_append ..))
  · exact this.1 (h'.trans (List.prefix_append ..))

/-- It fails only when every /24 of the pool overlaps a taken one. -/
theorem allocateSubnet_none {pool : Cidr} {taken : List Cidr} (hp : pool.length ≤ 24)
    (ht : ∀ t ∈ taken, t.length ≤ 32) (h : allocateSubnet pool taken = none) :
    ∀ c ∈ subnets pool 24, ∃ t ∈ taken, Cidr.Overlap 32 c t := by
  intro c hc
  have := List.find?_eq_none.mp h c hc
  simp only [Bool.not_eq_true', Bool.not_eq_false, List.any_eq_true, Bool.or_eq_true,
    Cidr.contains_iff] at this
  obtain ⟨t, htm, h'⟩ := this
  have hlen := (mem_subnets hp hc).2
  have := ht t htm
  refine ⟨t, htm, ?_⟩
  rcases h' with h' | h'
  · exact ⟨first 32 c, by simp [first]; omega, List.prefix_append .., h'⟩
  · exact ⟨first 32 t, by simp [first]; omega, h', List.prefix_append ..⟩

/-- **Likewise for IPv6**, where it is also never the prefix's first /64, the
host's. -/
theorem allocateSubnet6_sound {pool c : Cidr} {taken : List Cidr} (hp : pool.length ≤ 63)
    (ht : ∀ t ∈ taken, t.length ≤ 128) (h : allocateSubnet6 pool taken = some c) :
    pool <+: c ∧ c.length = 64 ∧ c ≠ pool ++ Bits.ofNat (64 - pool.length) 0 ∧
      ∀ t ∈ taken, ¬ Cidr.Overlap 128 c t := by
  have h1 := List.find?_some h
  have hm := List.mem_of_find?_eq_some h
  obtain ⟨hpc, hlen⟩ := mem_subnets (by omega) (List.mem_of_mem_drop hm)
  refine ⟨hpc, hlen, ?_, fun t htm hov => ?_⟩
  · -- The others are numbered from 1.
    rintro rfl
    have hpos : 0 < 2 ^ (64 - pool.length) := Nat.two_pow_pos _
    simp only [subnets, ← List.map_drop, List.mem_map] at hm
    obtain ⟨i, hi, heq⟩ := hm
    have hi' : 1 ≤ i ∧ i < 2 ^ (64 - pool.length) := by
      rw [List.range_eq_range', List.drop_range'] at hi
      simp only [List.mem_range'_1] at hi
      omega
    have := congrArg Bits.val (List.append_cancel_left heq)
    rw [Bits.val_ofNat_of_lt hi'.2, Bits.val_ofNat_of_lt hpos] at this
    omega
  · simp only [Bool.not_eq_true', List.any_eq_false, Bool.or_eq_true, Cidr.contains_iff, not_or]
      at h1
    have := h1 t htm
    exact ((Cidr.overlap_iff (by omega) (ht t htm)).mp hov).elim this.2 this.1

/-! ## IPv6 addresses -/

/-- `address6`: `net6` is the first address of the network's /64. -/
def address6 (net6 base ip : Nat) : Nat := net6 ||| (ip - base)

/-- **Different instances have different IPv6 addresses**: from one, both the /64
and the place in the IPv4 subnet can be told. -/
theorem address6_inj {k k' base base' ip ip' : Nat}
    (h : base ≤ ip) (h' : base' ≤ ip') (hip : ip < 2 ^ 32) (hip' : ip' < 2 ^ 32)
    (heq : address6 (2 ^ 64 * k) base ip = address6 (2 ^ 64 * k') base' ip') :
    k = k' ∧ ip - base = ip' - base' := by
  unfold address6 at heq
  rw [← Nat.two_pow_add_eq_or_of_lt (by omega), ← Nat.two_pow_add_eq_or_of_lt (by omega)] at heq
  omega

/-- It stays inside the network's /64. -/
theorem address6_inside {k base ip : Nat} (hip : ip < 2 ^ 32) :
    2 ^ 64 * k ≤ address6 (2 ^ 64 * k) base ip ∧
      address6 (2 ^ 64 * k) base ip < 2 ^ 64 * (k + 1) := by
  unfold address6
  rw [← Nat.two_pow_add_eq_or_of_lt (by omega)]
  omega

/-- `used`: what isn't free on a network, given the live instances' addresses. -/
def used (base : Nat) (net6 : Option Nat) (live : List (Nat × Option Nat)) : List Nat :=
  live.flatMap fun (ip, ip6) => ip :: match net6, ip6 with
    | some n, some a =>
      if n ≤ a ∧ a < n + 2 ^ 64 ∧ base + (a - n) < 2 ^ 32 then [base + (a - n)] else []
    | _, _ => []

/-- **What `used` leaves free is nobody's**: neither the IPv4 address, nor the
IPv6 address it makes for. -/
theorem used_free {base k a : Nat} {net6 : Option Nat} {live : List (Nat × Option Nat)}
    (hk : ∀ n, net6 = some n → n = 2 ^ 64 * k) (hb : base ≤ a) (ha : a < 2 ^ 32)
    (h : a ∉ used base net6 live) :
    ∀ x ∈ live, x.1 ≠ a ∧ ∀ n, net6 = some n → x.2 ≠ some (address6 n base a) := by
  rintro ⟨ip, ip6⟩ hx
  simp only [used, List.mem_flatMap, Prod.exists, not_exists, not_and, List.mem_cons, not_or] at h
  obtain ⟨h1, h2⟩ := h ip ip6 hx
  refine ⟨fun e => h1 e.symm, ?_⟩
  rintro n rfl rfl
  obtain rfl := hk n rfl
  have hin := address6_inside (k := k) (base := base) ha
  have heq : address6 (2 ^ 64 * k) base a = 2 ^ 64 * k + (a - base) := by
    unfold address6
    rw [← Nat.two_pow_add_eq_or_of_lt (by omega)]
  rw [heq] at h2 hin
  simp only at h2
  rw [ite_eq_left (by omega)] at h2
  simp only [List.mem_singleton] at h2
  omega

end Ownlab.Ipam
