/-!
# The metadata service

`Services` in `ownlab-daemon/src/services.rs` and `authorize` in
`ownlab-imds/src/server.rs`: who gets which secrets and S3 credentials. Instances are
told apart by the address they ask from.
-/

namespace Ownlab.Metadata

structure Instance where
  name : String
  project : String
  workload : String
  live : Bool
  orphaned : Bool
  ips : List Nat
  deriving DecidableEq

structure Spec where
  /-- `granted_secrets`: those in `secrets` and those its environment refers to. -/
  secrets : List String
  /-- Name, and whether it may read and write. -/
  buckets : List (String × Bool × Bool)

structure State where
  instances : List Instance
  /-- What is wanted now: a workload that was deleted has none. -/
  spec : String → String → Option Spec
  secret : String → String → Option String

/-- `Daemon::instance_by_ip`. -/
def State.who (s : State) (ip : Nat) : Option Instance :=
  s.instances.find? fun i => i.live && !i.orphaned && i.ips.contains ip

def State.askSecret (s : State) (ip : Nat) (name : String) : Option String := do
  let i ← s.who ip
  let spec ← s.spec i.project i.workload
  if name ∈ spec.secrets then s.secret i.project name else none

/-- No two instances that are up have an address in common (`Instances.addresses_unique`). -/
def State.Unique (s : State) : Prop :=
  ∀ i ∈ s.instances, ∀ j ∈ s.instances, i.live → j.live → ∀ ip ∈ i.ips, ip ∈ j.ips → i = j

theorem who_some {s : State} {ip : Nat} {i : Instance} (h : s.who ip = some i) :
    i ∈ s.instances ∧ i.live ∧ i.orphaned = false ∧ ip ∈ i.ips := by
  have a := List.mem_of_find?_eq_some h
  have b := List.find?_some h
  simp only [Bool.and_eq_true, Bool.not_eq_true', List.contains_iff_mem] at b
  exact ⟨a, b.1.1, b.1.2, b.2⟩

/-- The instance that has an address is the one that asks from it. -/
theorem who_iff {s : State} (hu : s.Unique) {ip : Nat} {i : Instance} :
    s.who ip = some i ↔ i ∈ s.instances ∧ i.live ∧ i.orphaned = false ∧ ip ∈ i.ips := by
  refine ⟨who_some, fun ⟨a, b, c, d⟩ => ?_⟩
  cases h : s.who ip with
  | none =>
    have := List.find?_eq_none.1 h i a
    simp [b, c, d] at this
  | some j =>
    obtain ⟨a', b', _, d'⟩ := who_some h
    rw [hu i a j a' b b' ip d d']

/-- **An instance reads a secret if and only if its workload, as it is now, is granted
it**, and gets the value that its own project has for it. That of a deleted workload
reads none. -/
theorem secret_iff {s : State} (hu : s.Unique) {i : Instance} (hi : i ∈ s.instances)
    (hl : i.live) {ip : Nat} (hip : ip ∈ i.ips) {name v : String} :
    s.askSecret ip name = some v ↔ i.orphaned = false ∧
      (∃ spec, s.spec i.project i.workload = some spec ∧ name ∈ spec.secrets) ∧
      s.secret i.project name = some v := by
  unfold State.askSecret
  cases ho : i.orphaned with
  | false =>
    rw [(who_iff hu).2 ⟨hi, hl, ho, hip⟩]
    cases hs : s.spec i.project i.workload with
    | none => simp [hs]
    | some spec => by_cases hn : name ∈ spec.secrets <;> simp [hs, hn]
  | true =>
    cases hw : s.who ip with
    | none => simp
    | some j =>
      obtain ⟨a, b, c, d⟩ := who_some hw
      rw [hu i hi j a hl b ip hip d, c] at ho; cases ho

/-! ## S3 credentials -/

structure Session where
  key : String
  instance_ : String
  expires : Nat

/-- `credential`: what the S3 server lets a temporary key do, in which project. -/
def State.credential (s : State) (sessions : List Session) (key : String) (now : Nat) :
    Option (String × List (String × Bool × Bool)) := do
  let k ← sessions.find? (·.key == key)
  if k.expires ≤ now then none else
  let i ← s.instances.find? (·.name == k.instance_)
  if !i.live || i.orphaned then none else
  let spec ← s.spec i.project i.workload
  return (i.project, spec.buckets)

/-- **Temporary credentials are good for what the workload they were issued to is granted
now**: not after they have expired, nor once the instance has stopped or its workload was
deleted. -/
theorem credential_current {s : State} {sessions : List Session} {key : String} {now : Nat}
    {project : String} {buckets : List (String × Bool × Bool)}
    (h : s.credential sessions key now = some (project, buckets)) :
    ∃ k ∈ sessions, k.key = key ∧ now < k.expires ∧ ∃ i ∈ s.instances, i.name = k.instance_ ∧
      i.live ∧ i.orphaned = false ∧ i.project = project ∧
      ∃ spec, s.spec i.project i.workload = some spec ∧ spec.buckets = buckets := by
  unfold State.credential at h
  cases hk : sessions.find? (·.key == key) with
  | none => simp [hk] at h
  | some k =>
    simp only [hk, Option.bind_eq_bind, Option.bind_some] at h
    split at h
    · cases h
    · rename_i he
      cases hi : s.instances.find? (·.name == k.instance_) with
      | none => simp [hi] at h
      | some i =>
        simp only [hi, Option.bind_some] at h
        split at h
        · cases h
        · rename_i hl
          cases hs : s.spec i.project i.workload with
          | none => simp [hs] at h
          | some spec =>
            simp only [hs, Option.bind_some, Option.pure_def, Option.some.injEq,
              Prod.mk.injEq] at h
            refine ⟨k, List.mem_of_find?_eq_some hk, by simpa using List.find?_some hk, by omega,
              i, List.mem_of_find?_eq_some hi, by simpa using List.find?_some hi, ?_, ?_, h.1,
              spec, hs, h.2⟩ <;> simp at hl <;> simp [hl]

/-! ## Sessions of the metadata service -/

/-- A session token: the payload's two parts, and whether it bears our signature, which
only `create_session` makes. -/
structure Token where
  expires : Int
  ip : Nat
  signed : Bool

structure Request where
  peer : Nat
  forwarded : Bool
  token : Option Token

/-- `create_session`. -/
def create (r : Request) (ttl now : Int) : Option Token :=
  if r.forwarded then none
  else if 1 ≤ ttl ∧ ttl ≤ 21600 then some ⟨now + ttl, r.peer, true⟩ else none

/-- `authorize`: the address that is asked for, if it is let in. -/
def authorize (r : Request) (now : Int) : Option Nat :=
  if r.forwarded then none else
  match r.token with
  | none => none
  | some t => if t.signed ∧ now ≤ t.expires ∧ t.ip = r.peer then some r.peer else none

/-- **A token only lets in who made it**, from the same address, in time, and never what a
proxy in the instance passes on. -/
theorem authorize_iff {r : Request} {now : Int} {ip : Nat} :
    authorize r now = some ip ↔ r.peer = ip ∧ r.forwarded = false ∧
      ∃ t, r.token = some t ∧ t.signed ∧ now ≤ t.expires ∧ t.ip = r.peer := by
  unfold authorize
  cases r.forwarded <;> cases r.token <;> simp <;> grind

/-- What `create_session` returns works, for as long as was asked for. -/
theorem create_works {r : Request} {ttl now : Int} {t : Token} (h : create r ttl now = some t)
    {later : Int} : authorize { r with token := some t } later = some r.peer ↔ later ≤ now + ttl := by
  unfold create at h
  split at h
  · cases h
  · rename_i hf
    split at h
    · injection h with h; subst h
      simp [authorize, hf]
    · cases h

end Ownlab.Metadata
