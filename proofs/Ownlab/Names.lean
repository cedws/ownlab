/-!
# What the DNS server answers (`ownlab-daemon/src/names.rs` and `services.rs`)

Names are their labels: `Dns.lean` is about how they are read.
-/

namespace Ownlab.Names

structure Net where
  network : String
  ip6 : Option Nat
  deriving DecidableEq

structure Instance where
  name : String
  project : String
  workload : String
  live : Bool
  orphaned : Bool
  /-- Running or starting. -/
  up : Bool
  nets : List Net

inductive Answer
  | metadata | s3 | records (ips : List Nat) | nxdomain | refused
  /-- Ask the host's resolver. -/
  | forward
  deriving DecidableEq

/-- `names::internal`: the labels before `ownlab.internal`. -/
def internal (name : List String) : Option (List String) :=
  if ["ownlab", "internal"].isSuffixOf name then some (name.take (name.length - 2)) else none

/-- An instance, workload, and project or network. -/
def labels : List String → Option (Option String × String × String)
  | [w, p] => some (none, w, p)
  | [i, w, p] => some (some i, w, p)
  | _ => none

def running (all : List Instance) (project workload : String) (instance_ : Option String) :
    List Instance :=
  all.filter fun i => i.live && !i.orphaned && i.project == project && i.workload == workload &&
    instance_.all (· == i.name) && i.up

def records (ips : List Nat) : Answer := if ips = [] then .nxdomain else .records ips

/-- `names::answer`. -/
def answer (all : List Instance) (me : Instance) (asked : List String) : Answer :=
  if asked = ["metadata"] then .metadata
  else if asked.getLast? = some "s3" then .s3
  else match labels asked with
    | none => .nxdomain
    | some (i, w, within) =>
      match me.nets.find? fun n => within == me.project || within == n.network with
      | none => .nxdomain
      | some net => records ((running all me.project w i).filterMap fun i =>
          (i.nets.find? (·.network == net.network)).bind (·.ip6))

/-- `instance_answer`. `resolve` is for names of devices on the tailnet. -/
def instanceAnswer (all : List Instance) (me : Option Instance) (name : List String)
    (resolve : Instance → List String → Option Nat) (egress : Instance → Bool)
    (aaaa ipv6 : Bool) : Answer :=
  match me with
  | none => .refused
  | some me => match internal name with
    | some asked => answer all me asked
    | none => match resolve me name with
      | some ip => .records [ip]
      | none =>
        if !egress me then .refused
        else if aaaa && !ipv6 then .records []
        else .forward

/-- `tailnet_answer`, to a device that may connect to some workloads. -/
def tailnetAnswer (all : List Instance) (mayEnter : String → String → Bool) (name : List String) :
    Answer :=
  match internal name with
  | none => .refused
  | some asked => match labels asked with
    | none => .nxdomain
    | some (i, w, p) =>
      if mayEnter p w then
        records ((running all p w i).filterMap fun i => i.nets.head?.bind (·.ip6))
      else .nxdomain

theorem mem_running {all : List Instance} {p w : String} {n : Option String} {i : Instance} :
    i ∈ running all p w n ↔ i ∈ all ∧ i.live = true ∧ i.orphaned = false ∧ i.project = p ∧
      i.workload = w ∧ (∀ x, n = some x → x = i.name) ∧ i.up = true := by
  cases n <;> simp [running, List.mem_filter, and_assoc]

theorem records_mem {ips l : List Nat} (h : records ips = .records l) : l = ips := by
  unfold records at h; split at h <;> simp_all

/-- **An instance is told of running instances of its own project only**, by their
address on a network that it is on, too. -/
theorem answer_own_project {all : List Instance} {me : Instance} {asked : List String}
    {ips : List Nat} (h : answer all me asked = .records ips) :
    ∀ ip ∈ ips, ∃ i ∈ all, i.live = true ∧ i.orphaned = false ∧ i.up = true ∧
      i.project = me.project ∧ i.workload ∈ asked ∧ ∃ n ∈ i.nets, n.ip6 = some ip ∧
        ∃ m ∈ me.nets, m.network = n.network := by
  unfold answer at h
  split at h
  · simp at h
  split at h
  · simp at h
  split at h
  · simp at h
  rename_i i w within hl
  split at h
  · simp at h
  rename_i net hnet
  obtain rfl := records_mem h
  intro ip hip
  obtain ⟨x, hx, hxip⟩ := List.mem_filterMap.mp hip
  obtain ⟨n, hn, hnip⟩ := Option.bind_eq_some_iff.mp hxip
  obtain ⟨h1, h2, h3, h4, h5, _, h7⟩ := mem_running.mp hx
  refine ⟨x, h1, h2, h3, h7, h4, ?_, n, List.mem_of_find?_eq_some hn, hnip, net,
    List.mem_of_find?_eq_some hnet, (by simpa using List.find?_some hn : n.network = net.network).symm⟩
  unfold labels at hl
  split at hl <;> simp at hl <;> simp [← hl.2.1, h5]

/-- **Every running instance of its project is found by its name**, if it has an
address on the first of its networks. -/
theorem answer_finds {all : List Instance} {me i : Instance} {net n : Net} {ip : Nat}
    (hnet : me.nets.head? = some net) (hi : i ∈ all) (hl : i.live = true)
    (ho : i.orphaned = false) (hu : i.up = true) (hp : i.project = me.project)
    (hs : me.project ≠ "s3") (hn : i.nets.find? (·.network == net.network) = some n)
    (hip : n.ip6 = some ip) : ∃ ips, ip ∈ ips ∧
      answer all me [i.name, i.workload, me.project] = .records ips ∧ ∃ ips', ip ∈ ips' ∧
      answer all me [i.workload, me.project] = .records ips' := by
  have hfind : me.nets.find? (fun n => me.project == me.project || me.project == n.network) =
      some net := by
    cases hm : me.nets with
    | nil => simp [hm] at hnet
    | cons a l => simp [hm] at hnet; simp [hnet]
  have key : ∀ x : Option String, (∀ y, x = some y → y = i.name) →
      ip ∈ (running all me.project i.workload x).filterMap fun i =>
        (i.nets.find? (·.network == net.network)).bind (·.ip6) := fun x hx =>
    List.mem_filterMap.mpr ⟨i, mem_running.mpr ⟨hi, hl, ho, hp, rfl, hx, hu⟩, by simp [hn, hip]⟩
  have k1 := key (some i.name) (by simp)
  have k2 := key none (by simp)
  refine ⟨_, k1, ?_, _, k2, ?_⟩
  · simp only [answer, labels, hfind]
    rw [ite_eq_right (by simp), ite_eq_right (by simp [hs]), records,
      ite_eq_right (List.ne_nil_of_mem k1)]
  · simp only [answer, labels, hfind]
    rw [ite_eq_right (by simp), ite_eq_right (by simp [hs]), records,
      ite_eq_right (List.ne_nil_of_mem k2)]

/-- **Only names that aren't internal are asked elsewhere**, and only for workloads
whose policy lets them reach the internet. -/
theorem forwarded {all : List Instance} {me : Option Instance} {name : List String}
    {resolve : Instance → List String → Option Nat} {egress : Instance → Bool} {aaaa ipv6 : Bool}
    (h : instanceAnswer all me name resolve egress aaaa ipv6 = .forward) :
    ¬["ownlab", "internal"] <:+ name ∧ ∃ i, me = some i ∧ egress i = true ∧ resolve i name = none := by
  unfold instanceAnswer at h
  split at h
  · simp at h
  rename_i me
  split at h
  · rename_i asked _
    unfold answer records at h
    split at h <;> (try split at h) <;> (try split at h) <;> (try split at h) <;> (try split at h) <;>
      simp at h
  rename_i hint
  split at h
  · simp at h
  rename_i hr
  split at h
  · simp at h
  rename_i he
  refine ⟨fun hs => ?_, me, rfl, by simpa using he, hr⟩
  unfold internal at hint
  rw [ite_eq_left (List.isSuffixOf_iff_suffix.mpr hs)] at hint
  simp at hint

/-- **A device on the tailnet finds only workloads that it may connect to**, and is
told the same about others as if they weren't there. -/
theorem tailnet_hidden {all all' : List Instance} {mayEnter : String → String → Bool}
    {name : List String} (h : ∀ i w p, (internal name).bind labels = some (i, w, p) → mayEnter p w = false) :
    tailnetAnswer all mayEnter name = tailnetAnswer all' mayEnter name := by
  unfold tailnetAnswer
  split
  · rfl
  · rename_i asked hi
    split
    · rfl
    · rename_i i w p hl
      have := h i w p (by simp [hi, hl])
      simp [this]

end Ownlab.Names
