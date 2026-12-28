/-!
# What is served on the tailnet

`node_mounts` in `ownlab-daemon/src/tailscale.rs`, `service_config` in
`tailscale/localapi.rs`, and which workload may have a service: `service_problems` in
`daemon.rs`.
-/

namespace Ownlab.Serve

/-! ## On the node's own name -/

inductive Server
  | registry | console | s3
  deriving DecidableEq, Repr

structure Mount where
  port : Nat
  /-- `/v2/`, or all. -/
  v2 : Bool
  server : Server
  deriving DecidableEq, Repr

/-- `free_s3_port`: S3 gets a port for itself. -/
def s3Port (registry web s3 : Option Nat) : Option Nat :=
  if s3 = registry ∨ s3 = web then none else s3

def mounts (registry web s3 : Option Nat) : List Mount :=
  (registry.map fun p => ⟨p, decide (web = some p), .registry⟩).toList ++
  (web.map fun p => ⟨p, false, .console⟩).toList ++
  ((s3Port registry web s3).map fun p => ⟨p, false, .s3⟩).toList

/-- Whom tailscaled asks: the one with the longer mount point. -/
def ask (l : List Mount) (port : Nat) (v2 : Bool) : Option Server :=
  ((l.find? fun m => m.port == port && m.v2 && v2) <|>
    l.find? fun m => m.port == port && !m.v2).map (·.server)

/-- **Each is found at its port**: the console and the registry can share one, where the
registry has `/v2/`, and nothing is in the way of another. -/
theorem ask_spec (registry web s3 : Option Nat) (port : Nat) (v2 : Bool) :
    ask (mounts registry web s3) port v2 =
      if registry = some port ∧ (v2 = true ∨ web ≠ some port) then some .registry
      else if web = some port then some .console
      else if s3 = some port then some .s3 else none := by
  cases registry with
  | none =>
    cases web with
    | none =>
      cases s3 with
      | none => simp [ask, mounts, s3Port]
      | some c => by_cases hc : c = port <;> simp [ask, mounts, s3Port, hc]
    | some b =>
      cases s3 with
      | none => by_cases hb : b = port <;> simp [ask, mounts, s3Port, hb]
      | some c =>
        by_cases hb : b = port <;> by_cases hc : c = port <;> by_cases hbc : c = b <;>
          simp_all [ask, mounts, s3Port]
  | some a =>
    cases web with
    | none =>
      cases s3 with
      | none => by_cases ha : a = port <;> simp [ask, mounts, s3Port, ha]
      | some c =>
        by_cases ha : a = port <;> by_cases hc : c = port <;> by_cases hac : c = a <;>
          simp_all [ask, mounts, s3Port]
    | some b =>
      by_cases hab : b = a
      · subst hab
        cases s3 with
        | none => by_cases ha : b = port <;> cases v2 <;> simp [ask, mounts, s3Port, ha]
        | some c =>
          by_cases ha : b = port <;> by_cases hc : c = port <;> by_cases hac : c = b <;>
            cases v2 <;> simp_all [ask, mounts, s3Port]
      · cases s3 with
        | none =>
          by_cases ha : a = port <;> by_cases hb : b = port <;> simp_all [ask, mounts, s3Port]
        | some c =>
          by_cases ha : a = port <;> by_cases hb : b = port <;> by_cases hc : c = port <;>
            by_cases hac : c = a <;> by_cases hbc : c = b <;> simp_all [ask, mounts, s3Port]

/-! ## Workloads, as services -/

inductive Mode
  | https | http | tcp
  deriving DecidableEq, Repr

structure Endpoint where
  mode : Mode
  port : Nat
  /-- The port inside the workload. -/
  target : Nat
  deriving DecidableEq, Repr

structure Service where
  name : String
  /-- Project and workload. -/
  owner : String × String
  endpoints : List Endpoint
  deriving DecidableEq, Repr

/-- What is served of a service at a port: how, and to which port of whom. The last one
counts, as in a JSON object. -/
def served (l : List Service) (name : String) (port : Nat) : Option (Mode × (String × String) × Nat) :=
  (l.reverse.find? (·.name == name)).bind fun s =>
    (s.endpoints.reverse.find? (·.port == port)).map fun e => (e.mode, s.owner, e.target)

/-- What projects are checked for: a service has one workload, and a port one endpoint. -/
structure Valid (l : List Service) : Prop where
  names : l.Pairwise fun a b => a.name ≠ b.name
  ports : ∀ s ∈ l, s.endpoints.Pairwise fun a b => a.port ≠ b.port

theorem find_last {α : Type} {β : Type} [DecidableEq β] (key : α → β) {l : List α}
    (h : l.Pairwise fun a b => key a ≠ key b) (k : β) (a : α) :
    l.reverse.find? (key · == k) = some a ↔ a ∈ l ∧ key a = k := by
  constructor
  · intro hf
    exact ⟨List.mem_reverse.1 (List.mem_of_find?_eq_some hf), by simpa using List.find?_some hf⟩
  · rintro ⟨ha, rfl⟩
    cases hf : l.reverse.find? (key · == key a) with
    | none => exact absurd (List.find?_eq_none.1 hf a (List.mem_reverse.2 ha)) (by simp)
    | some b =>
      have hb := List.mem_reverse.1 (List.mem_of_find?_eq_some hf)
      have hk : key b = key a := by simpa using List.find?_some hf
      induction l with
      | nil => cases ha
      | cons c l ih =>
        obtain ⟨h1, h2⟩ := List.pairwise_cons.1 h
        rcases List.mem_cons.1 ha with rfl | ha' <;> rcases List.mem_cons.1 hb with rfl | hb'
        · rfl
        · exact absurd hk.symm (h1 b hb')
        · exact absurd hk (h1 a ha')
        · cases hg : l.reverse.find? (key · == key a) with
          | none => exact absurd (List.find?_eq_none.1 hg a (List.mem_reverse.2 ha')) (by simp)
          | some d =>
            have : d = b := by
              rw [List.reverse_cons, List.find?_append, hg] at hf; simpa using hf
            exact ih h2 ha' (this ▸ hg) hb'

/-- **A service leads to the workload that has it, and to no other**: exactly what its
endpoints say is served, each at its port. -/
theorem served_iff {l : List Service} (h : Valid l) {name : String} {port : Nat} {m : Mode}
    {owner : String × String} {target : Nat} :
    served l name port = some (m, owner, target) ↔
      ∃ s ∈ l, s.name = name ∧ s.owner = owner ∧ ⟨m, port, target⟩ ∈ s.endpoints := by
  unfold served
  simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff, Prod.mk.injEq]
  constructor
  · rintro ⟨s, hs, e, he, h1, h2, h3⟩
    obtain ⟨hs, hn⟩ := (find_last (·.name) h.names name s).1 hs
    obtain ⟨he, hp⟩ := (find_last (·.port) (h.ports s hs) port e).1 he
    refine ⟨s, hs, hn, h2, ?_⟩
    have : (⟨m, port, target⟩ : Endpoint) = e := by cases e; simp_all
    exact this ▸ he
  · rintro ⟨s, hs, hn, ho, he⟩
    exact ⟨s, (find_last (·.name) h.names name s).2 ⟨hs, hn⟩, ⟨m, port, target⟩,
      (find_last (·.port) (h.ports s hs) port _).2 ⟨he, rfl⟩, rfl, ho, rfl⟩

end Ownlab.Serve
