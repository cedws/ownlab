/-!
# Decisions at the edges

What the kernel, agents and people give ownlab, and what it tells them: packets that wait for a
decision (`held_in` in `ownlab-nft/src/queue.rs`), requests of agents (`is_current` in
`ownlab-daemon/src/mcp.rs`), addresses of other daemons (`normalize_url` in
`ownlab-client/src/hosts.rs`), which changes need new instances (`same_runtime` in
`ownlab-api/src/resource.rs`), durations (there, too), and what is reported as having changed
(`changes` in `ownlab-daemon/src/events.rs`).
-/

namespace Ownlab.Edges

/-! ## Packets that the kernel holds -/

/-- Each below 256. -/
abbrev Bytes := List Nat

def pad (n : Nat) : Nat := (n + 3) / 4 * 4
def pad4 (b : Bytes) : Bytes := b ++ List.replicate (pad b.length - b.length) 0

theorem pad_ge (n : Nat) : n ≤ pad n := by unfold pad; omega

@[simp] theorem pad4_length (b : Bytes) : (pad4 b).length = pad b.length := by
  have := pad_ge b.length
  simp [pad4]; omega

theorem drop_pad4 (b r : Bytes) : (pad4 b ++ r).drop (pad b.length) = r := by
  rw [← pad4_length]; exact List.drop_left

def le2 (n : Nat) : Bytes := [n % 256, n / 256 % 256]
def le4 (n : Nat) : Bytes := [n % 256, n / 256 % 256, n / 65536 % 256, n / 16777216 % 256]
def be4 (n : Nat) : Bytes := [n / 16777216 % 256, n / 65536 % 256, n / 256 % 256, n % 256]

/-- `wire::attributes`. The fuel is more than there can be. -/
def attributes : Nat → Bytes → List (Nat × Bytes)
  | 0, _ => []
  | fuel + 1, data => match data with
    | a :: b :: c :: d :: _ =>
      if 4 ≤ a + 256 * b ∧ a + 256 * b ≤ data.length then
        ((c + 256 * d) % 0x4000, (data.take (a + 256 * b)).drop 4) ::
          attributes fuel (data.drop (pad (a + 256 * b)))
      else []
    | _ => []

/-- How the kernel writes one. -/
def attr (ty : Nat) (value : Bytes) : Bytes := pad4 (le2 (4 + value.length) ++ le2 ty ++ value)

theorem attributes_cons {ty : Nat} {value rest : Bytes} (hty : ty < 0x4000)
    (hl : value.length < 65532) (fuel : Nat) :
    attributes (fuel + 1) (attr ty value ++ rest) = (ty, value) :: attributes fuel rest := by
  have e : (4 + value.length) % 256 + 256 * ((4 + value.length) / 256 % 256) = 4 + value.length := by
    omega
  have t : (ty % 256 + 256 * (ty / 256 % 256)) % 0x4000 = ty := by omega
  have hb : (le2 (4 + value.length) ++ le2 ty ++ value).length = 4 + value.length := by
    simp [le2]; omega
  have hd := drop_pad4 (le2 (4 + value.length) ++ le2 ty ++ value) rest
  rw [hb] at hd
  have hlen : 4 + value.length ≤ (attr ty value ++ rest).length := by
    have := pad_ge (4 + value.length)
    rw [List.length_append, attr, pad4_length, hb]; omega
  have ht : ((attr ty value ++ rest).take (4 + value.length)).drop 4 = value := by
    rw [attr, pad4, List.append_assoc, List.take_left' hb]; rfl
  have hform : attr ty value ++ rest = (4 + value.length) % 256 :: (4 + value.length) / 256 % 256 ::
      ty % 256 :: ty / 256 % 256 :: (attr ty value ++ rest).drop 4 := rfl
  rw [hform, attributes, ← hform, e, ite_eq_left ⟨by omega, hlen⟩, ht, t]
  rw [attr, hd]

structure Held where
  id : Nat
  head : Bytes
  deriving DecidableEq, Repr

/-- The last attribute of each type counts. -/
def heldOf (attrs : List (Nat × Bytes)) : Option Held :=
  let last := fun ty => (attrs.filter (·.1 = ty)).getLast?.map (·.2)
  match last 1 with
  | some (a :: b :: c :: d :: _) =>
    some ⟨a * 16777216 + b * 65536 + c * 256 + d, (last 10).getD []⟩
  | _ => none

/-- `held_in`. -/
def heldIn : Nat → Bytes → List Held
  | 0, _ => []
  | fuel + 1, data => match data with
    | a :: b :: c :: d :: e :: f :: _ =>
      if 20 ≤ data.length then
        if 20 ≤ a + 256 * b + 65536 * c + 16777216 * d ∧
            a + 256 * b + 65536 * c + 16777216 * d ≤ data.length then
          let here := if e + 256 * f = 0x300 then
            (heldOf (attributes data.length
              ((data.take (a + 256 * b + 65536 * c + 16777216 * d)).drop 20))).toList else []
          here ++ heldIn fuel (data.drop (pad (a + 256 * b + 65536 * c + 16777216 * d)))
        else []
      else []
    | _ => []

/-- How the kernel writes one: what else is in the headers doesn't matter. -/
def message (p : Held) (extra rest10 : Bytes) : Bytes :=
  let attrs := attr 1 (be4 p.id ++ extra) ++ attr 10 p.head
  le4 (20 + attrs.length) ++ le2 0x300 ++ rest10.take 14 ++ List.replicate (14 - rest10.length) 0 ++ attrs

theorem attr_dvd (ty : Nat) (v : Bytes) : ∃ k, (attr ty v).length = 4 * k ∧ 1 ≤ k := by
  rw [attr, pad4_length]
  exact ⟨((le2 (4 + v.length) ++ le2 ty ++ v).length + 3) / 4, by simp only [pad]; omega, by
    simp [le2]; omega⟩

theorem heldIn_cons {p : Held} (hid : p.id < 2 ^ 32) (hh : p.head.length < 65532)
    {extra : Bytes} (he : extra.length < 65528) (more rest : Bytes) (fuel : Nat) :
    heldIn (fuel + 1) (message p extra more ++ rest) = p :: heldIn fuel rest := by
  obtain ⟨k, hk, _⟩ := attr_dvd 1 (be4 p.id ++ extra)
  obtain ⟨m, hm, _⟩ := attr_dvd 10 p.head
  have hk' : 4 * k ≤ 65536 := by
    rw [← hk, attr, pad4_length]; simp [le2, be4, pad]; omega
  have hm' : 4 * m ≤ 65540 := by
    rw [← hm, attr, pad4_length]; simp [le2, pad]; omega
  generalize hA : attr 1 (be4 p.id ++ extra) ++ attr 10 p.head = A
  have hAl : A.length = 4 * k + 4 * m := by rw [← hA, List.length_append, hk, hm]
  generalize hn : 20 + A.length = n
  have hmsg : message p extra more = le4 n ++ le2 0x300 ++ more.take 14 ++
      List.replicate (14 - more.length) 0 ++ A := by simp only [message, hA, hn]
  have hf : (le4 n ++ le2 0x300 ++ more.take 14 ++ List.replicate (14 - more.length) 0).length = 20 := by
    simp [le4, le2]; omega
  have hlen : (message p extra more).length = n := by rw [hmsg, List.length_append, hf, hn]
  have e : n % 256 + 256 * (n / 256 % 256) + 65536 * (n / 65536 % 256) +
      16777216 * (n / 16777216 % 256) = n := by omega
  have hp : pad n = n := by unfold pad; omega
  have hform : message p extra more ++ rest = n % 256 :: n / 256 % 256 :: n / 65536 % 256 ::
      n / 16777216 % 256 :: 0 :: 3 :: (message p extra more ++ rest).drop 6 := by rw [hmsg]; rfl
  have hl : n ≤ (message p extra more ++ rest).length := by rw [List.length_append, hlen]; omega
  have hbody : ((message p extra more ++ rest).take n).drop 20 = A := by
    rw [← hlen, List.take_left, hmsg, ← hf, List.drop_left]
  have hattrs : ∀ f, 2 ≤ f → attributes f A = [(1, be4 p.id ++ extra), (10, p.head)] := by
    intro f hf'
    obtain ⟨g, rfl⟩ : ∃ g, f = g + 2 := ⟨f - 2, by omega⟩
    rw [← hA, attributes_cons (by omega) (by simp [be4]; omega),
      ← List.append_nil (attr 10 p.head), attributes_cons (by omega) hh]
    cases g <;> rfl
  rw [hform, heldIn, ← hform, ite_eq_left (by omega), e, ite_eq_left ⟨by omega, hl⟩, hbody, hattrs _ (by omega)]
  have hid' : p.id / 16777216 % 256 * 16777216 + p.id / 65536 % 256 * 65536 + p.id / 256 % 256 * 256 +
      p.id % 256 = p.id := by omega
  have hdrop : (message p extra more ++ rest).drop (pad n) = rest := by
    rw [hp, ← hlen, List.drop_left]
  rw [hdrop]
  simp [heldOf, be4, hid']

/-- **Every packet that the kernel holds is read as it was written**, however many come at once. -/
theorem heldIn_all {ps : List (Held × Bytes × Bytes)}
    (h : ∀ p ∈ ps, p.1.id < 2 ^ 32 ∧ p.1.head.length < 65532 ∧ p.2.1.length < 65528) (fuel : Nat) :
    heldIn (ps.length + fuel) (ps.map fun p => message p.1 p.2.1 p.2.2).flatten = ps.map (·.1) := by
  induction ps with
  | nil => cases fuel <;> simp [heldIn]
  | cons p ps ih =>
    obtain ⟨a, b, c⟩ := h p (.head _)
    have : (p :: ps).length + fuel = (ps.length + fuel) + 1 := by simp; omega
    rw [this, List.map_cons, List.flatten_cons, heldIn_cons a b c, List.map_cons,
      ih fun q hq => h q (.tail _ hq)]

/-! ## Requests of agents -/

def current : String := "2026-07-28"
def earlier : List String := ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]

/-- The headers, without their encoding. -/
structure Headers where
  version : Option String
  method : Option String
  name : Option String
  deriving Repr

structure Body where
  /-- The revision in `_meta`. -/
  version : Option String
  method : String
  /-- The tool. -/
  name : Option String
  deriving Repr

inductive Verdict
  | current | earlier | mismatch | unsupported
  deriving DecidableEq, Repr

def isCurrent (h : Headers) (b : Body) : Verdict :=
  match b.version with
  | none => match h.version with
    | none => .earlier
    | some v => if v ∈ earlier then .earlier else if v = current then .mismatch else .unsupported
  | some v =>
    if v ≠ current then .unsupported
    else if h.version = some v ∧ h.method = some b.method ∧
      (b.method = "tools/call" → b.name ≠ none → h.name = b.name) then .current
    else .mismatch

/-- **What is done is what the headers say**, which something in between may have gone by: the
method, and the tool. -/
theorem current_agrees {h : Headers} {b : Body} (hc : isCurrent h b = .current) :
    h.version = some current ∧ b.version = some current ∧ h.method = some b.method ∧
      (b.method = "tools/call" → ∀ t, b.name = some t → h.name = some t) := by
  unfold isCurrent at hc
  split at hc
  · split at hc
    · cases hc
    · split at hc
      · cases hc
      · split at hc <;> cases hc
  · rename_i v hv
    split at hc
    · cases hc
    · rename_i hv'
      have hv' : v = current := Decidable.not_not.1 hv'
      split at hc
      · rename_i k
        exact ⟨hv' ▸ k.1, hv' ▸ hv, k.2.1, fun hm t ht => by rw [k.2.2 hm (by simp [ht]), ht]⟩
      · cases hc

/-- A request in the current revision is never taken for an earlier one, whose headers nobody
compares. -/
theorem earlier_says_nothing {h : Headers} {b : Body} (hc : isCurrent h b = .earlier) :
    b.version = none ∧ h.version ≠ some current := by
  unfold isCurrent at hc
  split at hc
  · rename_i hb
    refine ⟨hb, fun e => ?_⟩
    rw [e] at hc
    simp [earlier, current] at hc
  · split at hc
    · cases hc
    · split at hc <;> cases hc

/-! ## Addresses of other daemons -/

structure Url where
  scheme : String
  host : String
  port : Option Nat
  /-- It has a user name or a password in it. -/
  user : Bool
  deriving Repr

def isLocal (host : String) : Bool := host ∈ ["localhost", "127.0.0.1", "[::1]"]

def normalize (u : Url) : Option String :=
  if (u.scheme = "https" ∨ u.scheme = "http" ∧ isLocal u.host) ∧ u.user = false then
    let usual := if u.scheme = "https" then 443 else 80
    some (u.scheme ++ "://" ++ u.host ++ match u.port with
      | some p => if p = usual then "" else ":" ++ toString p
      | none => "")
  else none

/-- **Tokens don't cross a network in the clear.** -/
theorem only_safe {u : Url} (h : (normalize u).isSome) :
    (u.scheme = "https" ∨ isLocal u.host = true) ∧ u.user = false := by
  unfold normalize at h
  split at h
  · rename_i k; exact ⟨k.1.imp id (·.2), k.2⟩
  · cases h

/-! ## Changes that need new instances -/

/-- Each field of a workload, and whether instances go on as they are if only it changes. -/
def workloadFields : List (String × Bool) :=
  [("name", false), ("kind", false), ("image", false), ("entrypoint", false), ("command", false),
   ("cpus", false), ("memory", false), ("replicas", true), ("restart", false), ("env", false),
   ("secrets", false), ("ports", false), ("networks", true), ("flows", true), ("egress", true),
   ("buckets", true), ("service", true), ("mounts", false), ("scratch", false), ("limits", false),
   ("nested_containers", false), ("sockets", false), ("schedule", false), ("timezone", false),
   ("concurrency", false), ("timeout", false), ("history", true), ("idle", true), ("disk", false),
   ("ssh_keys", false), ("user_data", false)]

def databaseFields : List (String × Bool) :=
  [("name", false), ("engine", false), ("image", false), ("cpus", false), ("memory", false),
   ("storage", true), ("drive", false), ("user", false), ("database", false), ("config", false),
   ("env", false), ("query_stats", false), ("backup", true)]

abbrev Spec (α : Type) := String → α

def sameRuntime [DecidableEq α] (fields : List (String × Bool)) (a b : Spec α) : Bool :=
  fields.all fun (f, live) => live || a f = b f

/-- **Instances only go on if all that they were made from is as it was.** -/
theorem same_runtime [DecidableEq α] {fields : List (String × Bool)} {a b : Spec α} :
    sameRuntime fields a b = true ↔ ∀ f, (f, false) ∈ fields → a f = b f := by
  simp only [sameRuntime, List.all_eq_true, Bool.or_eq_true, decide_eq_true_eq]
  constructor
  · intro h f hf; simpa using h _ hf
  · rintro h ⟨f, _ | _⟩ hf
    · exact .inr (h f hf)
    · exact .inl rfl

/-! ## Durations -/

def units : List (Nat × Char) := [(86400, 'd'), (3600, 'h'), (60, 'm'), (1, 's')]

/-- How many of each unit: what is written, except that those without any are left out. -/
def split (secs : Nat) : List Nat :=
  [secs / 86400, secs % 86400 / 3600, secs % 3600 / 60, secs % 60]

/-- **A duration is written as what it is.** -/
theorem split_sum (secs : Nat) :
    ((split secs).zip units).foldl (fun n (k, len, _) => n + k * len) 0 = secs := by
  simp only [split, units, List.zip_cons_cons, List.zip_nil_right, List.foldl_cons, List.foldl_nil]
  omega

def duration (secs : Nat) : String :=
  if secs = 0 then "0s" else
    String.join (((split secs).zip units).filterMap fun (k, _, c) =>
      if k = 0 then none else some s!"{k}{c}")

/-! ## What is reported -/

/-- About a secret, say, that was `old` and is `new`. -/
def said [DecidableEq α] : Option α → Option α → Option String
  | none, some _ => some "created"
  | some _, none => some "deleted"
  | some a, some b => if a = b then none else some "updated"
  | none, none => none

/-- **Every change is reported, and nothing else.** -/
theorem said_iff [DecidableEq α] (a b : Option α) : said a b ≠ none ↔ a ≠ b := by
  cases a <;> cases b <;> simp [said]

structure Workload where
  stopped : Bool
  generation : Nat
  spec : Nat
  deriving DecidableEq, Repr

def saidOfWorkload : Option Workload → Option Workload → Option String
  | none, some _ => some "created"
  | some _, none => some "deleted"
  | some a, some b =>
    if a.stopped ≠ b.stopped then some (if b.stopped then "stopped" else "started")
    else if a.generation ≠ b.generation then some "updated"
    else if a.spec ≠ b.spec then some "policy-updated"
    else none
  | none, none => none

theorem workload_iff (a b : Option Workload) : saidOfWorkload a b ≠ none ↔ a ≠ b := by
  cases a with
  | none => cases b <;> simp [saidOfWorkload]
  | some a =>
    cases b with
    | none => simp [saidOfWorkload]
    | some b =>
      obtain ⟨s, g, p⟩ := a
      obtain ⟨s', g', p'⟩ := b
      simp only [saidOfWorkload]
      split
      · rename_i h; simp_all
      · split
        · rename_i h; simp_all
        · split <;> simp_all

/-! ## What is purged (`matching` in `ownlab-cli/src/trash.rs`) -/

structure Entry where
  id : String
  name : String
  deriving DecidableEq, Repr

/-- The one with this id, or else all of this name. -/
def matching (all : List Entry) (key : String) : List Entry :=
  match all.find? (·.id = key) with
  | some e => [e]
  | none => all.filter (·.name = key)

/-- **Only what was named is purged**: an entry of this id or name. -/
theorem matching_only {all : List Entry} {key : String} {e : Entry} (h : e ∈ matching all key) :
    e ∈ all ∧ (e.id = key ∨ e.name = key) := by
  unfold matching at h
  split at h
  · rename_i f hf
    obtain rfl := List.mem_singleton.1 h
    exact ⟨List.mem_of_find?_eq_some hf, .inl (by simpa using List.find?_some hf)⟩
  · simp only [List.mem_filter, decide_eq_true_eq] at h
    exact ⟨h.1, .inr h.2⟩

end Ownlab.Edges
