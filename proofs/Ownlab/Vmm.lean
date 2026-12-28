/-!
# Virtual machines

`ownlab-vmm`: what cloud-hypervisor is told to make (`VmSpec::config`), and how a saved VM's
configuration is made to fit another instance (`saved::adapt`). What cloud-hypervisor does
with it isn't modelled.
-/

namespace Ownlab.Vmm

structure Disk where
  serial : String
  path : String
  /-- What the guest knows it by. -/
  queues : Nat
  deriving DecidableEq

structure Net where
  tap : String
  mac : String
  queues : Nat
  deriving DecidableEq

structure Config where
  cpus : Nat
  maxCpus : Nat
  /-- In MiB, and what can be added. -/
  memory : Nat
  room : Nat
  kernel : String
  disks : List Disk
  nets : List Net
  /-- The guest's CID, and the socket on the host. -/
  vsock : Option (Nat × String)
  serial : String
  console : String
  /-- What else the VMM may read, and write. -/
  rules : List (String × String)
  landlock : Bool
  deriving DecidableEq

structure Spec where
  cpus : Nat
  memory : Nat
  /-- Most CPUs, and MiB of memory, it can be resized to. -/
  hotplug : Option (Nat × Nat)
  kernel : String
  disks : List (String × String)
  nets : List (String × String)
  vsock : Option (Nat × String)
  serial : String
  console : String
  read : List String
  snapshots : Option String

/-- `queue_pairs`. -/
def pairs (cpus : Nat) : Nat := min (max cpus 1) 8

def room (memory : Nat) : Option (Nat × Nat) → Nat
  | none => 0
  | some (_, most) => let r := most - memory; r - r % 128

def Spec.config (s : Spec) : Config where
  cpus := s.cpus
  maxCpus := match s.hotplug with | none => s.cpus | some (most, _) => max most s.cpus
  memory := s.memory
  room := room s.memory s.hotplug
  kernel := s.kernel
  disks := s.disks.map fun (serial, path) => ⟨serial, path, pairs s.cpus⟩
  nets := s.nets.map fun (tap, mac) => ⟨tap, mac, 2 * pairs s.cpus⟩
  vsock := s.vsock
  serial := s.serial
  console := s.console
  rules := s.read.map (·, "r") ++ s.snapshots.toList.map (·, "rw")
  landlock := true

def fit (new : List Disk) (d : Disk) : Option Disk :=
  (new.find? (·.serial == d.serial)).map fun n => { d with path := n.path }

/-- `saved::adapt`. -/
def adapt (old new : Config) : Option Config :=
  if old.disks.length ≠ new.disks.length ∨ old.nets.length ≠ new.nets.length then none else
  (old.disks.mapM (fit new.disks)).map fun disks => { old with
    disks
    nets := old.nets.zipWith (fun o n => { o with tap := n.tap, mac := n.mac }) new.nets
    vsock := old.vsock.bind fun (cid, _) => new.vsock.map fun (_, socket) => (cid, socket)
    kernel := new.kernel, serial := new.serial, console := new.console, rules := new.rules
    landlock := true }

/-- Whether its TAPs are to have several queues. -/
def Config.multiQueue (c : Config) : Bool := c.nets.any (2 < ·.queues)

/-- Everything on the host that a VMM gets to use. -/
def Config.resources (c : Config) : List String :=
  c.kernel :: c.serial :: c.console :: c.disks.map (·.path) ++ c.nets.map (·.tap) ++
    c.vsock.toList.map (·.2) ++ c.rules.map (·.1)

/-- **There is room for as much as was asked for, less than a block short of it**, and
never for more. -/
theorem room_spec {memory cpus most : Nat} (h : memory ≤ most) :
    128 ∣ room memory (some (cpus, most)) ∧ memory + room memory (some (cpus, most)) ≤ most ∧
      most < memory + room memory (some (cpus, most)) + 128 := by
  unfold room
  simp only
  omega

/-- A TAP has several queues exactly when the VMM opens it with several: the kernel refuses
the other mix. -/
theorem queues_agree {s : Spec} (h : s.nets ≠ []) :
    s.config.multiQueue = decide (1 < pairs s.cpus) := by
  obtain ⟨n, ns, e⟩ := List.exists_cons_of_ne_nil h
  rw [Bool.eq_iff_iff]
  simp only [Config.multiQueue, Spec.config, List.any_eq_true, List.mem_map, decide_eq_true_eq]
  constructor
  · rintro ⟨_, ⟨_, _, rfl⟩, h⟩; simp only at h; omega
  · intro h
    exact ⟨_, ⟨n, by simp [e], rfl⟩, by simp only; omega⟩

theorem mapM_fit {new old ds : List Disk} (h : old.mapM (fit new) = some ds) :
    ds.map (fun d => (d.serial, d.queues)) = old.map (fun d => (d.serial, d.queues)) ∧
      ∀ d ∈ ds, ∃ n ∈ new, n.serial = d.serial ∧ n.path = d.path := by
  induction old generalizing ds with
  | nil => simp only [List.mapM_nil, Option.pure_def, Option.some.injEq] at h; subst h; simp
  | cons o old ih =>
    simp only [List.mapM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff, Option.pure_def,
      Option.some.injEq] at h
    obtain ⟨d, hd, ds', h, rfl⟩ := h
    obtain ⟨n, hn, rfl⟩ := Option.map_eq_some_iff.1 hd
    obtain ⟨a, b⟩ := ih h
    refine ⟨by simp [a], fun x hx => ?_⟩
    rcases List.mem_cons.1 hx with rfl | hx
    · exact ⟨n, List.mem_of_find?_eq_some hn, by simpa using List.find?_some hn, rfl⟩
    · exact b x hx

/-- **A VM brought back has the hardware its memory knows, and only the new instance's files,
sockets and TAPs**, and is confined. Each disk is the one with its serial. -/
theorem adapt_spec {old new c : Config} (h : adapt old new = some c) :
    (∀ r ∈ c.resources, r ∈ new.resources) ∧ c.landlock = true ∧ c.rules = new.rules ∧
      (∀ d ∈ c.disks, ∃ n ∈ new.disks, n.serial = d.serial ∧ n.path = d.path) ∧
      c.disks.map (fun d => (d.serial, d.queues)) = old.disks.map (fun d => (d.serial, d.queues)) ∧
      c.nets.map (·.queues) = old.nets.map (·.queues) ∧ c.nets.map (·.mac) = new.nets.map (·.mac) ∧
      (c.cpus, c.maxCpus, c.memory, c.room) = (old.cpus, old.maxCpus, old.memory, old.room) := by
  unfold adapt at h
  split at h
  · cases h
  · rename_i hl
    simp only [ne_eq, not_or, Decidable.not_not] at hl
    obtain ⟨ds, hd, rfl⟩ := Option.map_eq_some_iff.1 h
    obtain ⟨a, b⟩ := mapM_fit hd
    have taps : ∀ (o n : List Net), o.length = n.length →
        (o.zipWith (fun o n => { o with tap := n.tap, mac := n.mac }) n).map (·.tap) = n.map (·.tap) ∧
        (o.zipWith (fun o n => { o with tap := n.tap, mac := n.mac }) n).map (·.mac) = n.map (·.mac) ∧
        (o.zipWith (fun o n => { o with tap := n.tap, mac := n.mac }) n).map (·.queues) =
          o.map (·.queues) := by
      intro o
      induction o with
      | nil => intro n hn; cases n <;> simp_all
      | cons x o ih =>
        intro n hn
        cases n with
        | nil => simp at hn
        | cons y n =>
          obtain ⟨p, q, r⟩ := ih n (by simpa using hn)
          simp [p, q, r]
    obtain ⟨t, m, q⟩ := taps old.nets new.nets hl.2
    refine ⟨fun r hr => ?_, rfl, rfl, b, a, q, m, rfl⟩
    simp only [Config.resources, List.cons_append, List.mem_cons, List.mem_append, t] at hr ⊢
    rcases hr with h | h | h | ((h | h) | h) | h
    · exact .inl h
    · exact .inr (.inl h)
    · exact .inr (.inr (.inl h))
    · obtain ⟨d, hd, rfl⟩ := List.mem_map.1 h
      obtain ⟨n, hn, _, e⟩ := b d hd
      exact .inr (.inr (.inr (.inl (.inl (.inl (e ▸ List.mem_map_of_mem hn))))))
    · exact .inr (.inr (.inr (.inl (.inl (.inr h)))))
    · refine .inr (.inr (.inr (.inl (.inr ?_))))
      cases ho : old.vsock <;> cases hn : new.vsock <;> simp_all
    · exact .inr (.inr (.inr (.inr h)))

end Ownlab.Vmm
