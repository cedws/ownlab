/-!
# Ports published on the host (`ownlab-daemon/src/daemon.rs`, `network.rs`)

Which ones a project may have (`problems`, `check_change`), and where connections
to them go (`compute`).
-/

namespace Ownlab.Published

abbrev Name := String

inductive Ip
  | v4 (a : Nat)
  | v6 (a : Nat)
  deriving DecidableEq, Repr

/-- `is_unspecified`: all of the host's addresses. -/
def Ip.isAny : Ip → Bool
  | .v4 a => a == 0
  | .v6 a => a == 0

/-- Whether something listening on both would clash. -/
def overlap (a b : Ip) : Bool := a == b || a.isAny || b.isAny

structure Port where
  host : Nat
  guest : Nat
  bind : Option Ip
  tcp : Bool
  deriving DecidableEq, Repr

structure Workload where
  name : Name
  ports : List Port
  /-- It sleeps when nobody uses it (`idle`), and isn't stopped. -/
  idle : Bool
  deriving DecidableEq, Repr

/-- The daemon's settings. -/
structure Host where
  /-- Where ports are published that don't say. -/
  bind : Ip
  /-- The first port that isn't privileged. -/
  first : Nat
  registry : Option (Ip × Nat)
  setup : Option (Ip × Nat)

abbrev Projects := List (Name × List Workload)

/-- A published port, with its workload and place there. -/
abbrev Entry := Name × Nat × Port

def entries (ws : List Workload) : List Entry :=
  ws.flatMap fun w => w.ports.zipIdx.map fun (p, i) => (w.name, i, p)

/-! ## What is refused -/

inductive Why
  | privileged | registry | setup
  | taken (project workload : Name)
  | twice (workload : Name)
  | udp
  deriving DecidableEq, Repr

/-- A `ValidationError`: its path has the workload and index, the message the rest. -/
structure Problem where
  workload : Name
  index : Nat
  host : Nat
  why : Why
  deriving DecidableEq, Repr

def Host.on (H : Host) (p : Port) : Ip := p.bind.getD H.bind

/-- Whether `p` clashes with what listens on `s`. -/
def clash (H : Host) (p : Port) (s : Option (Ip × Nat)) : Bool :=
  s.any fun (ip, port) => p.host == port && overlap (H.on p) ip

/-- `port_problems`. -/
def hostProblems (H : Host) (all : Projects) (project : Name) (ws : List Workload) : List Problem :=
  let others := (all.filter (·.1 ≠ project)).flatMap fun (o, ws) => (entries ws).map (o, ·)
  (entries ws).flatMap fun (w, i, p) =>
    let problem (b : Bool) (why : Why) := if b then [Problem.mk w i p.host why] else []
    problem (p.host < H.first) .privileged ++ problem (clash H p H.registry) .registry ++
      problem (clash H p H.setup) .setup ++
      match others.find? fun (_, _, _, q) => clash H p (some (H.on q, q.host)) with
        | some (o, w', _) => [⟨w, i, p.host, .taken o w'⟩]
        | none => []

/-- What `validate` says about ports. `seen` are those before, the last one first. -/
def ownProblems : List Entry → (seen : List ((Nat × Bool) × Name)) → List Problem
  | [], _ => []
  | (w, i, p) :: es, seen =>
    (if p.tcp then [] else [⟨w, i, p.host, .udp⟩]) ++
      (match seen.lookup (p.host, p.tcp) with
        | some other => [⟨w, i, p.host, .twice other⟩]
        | none => []) ++
      ownProblems es (((p.host, p.tcp), w) :: seen)

def problems (H : Host) (all : Projects) (project : Name) (ws : List Workload) : List Problem :=
  ownProblems (entries ws) [] ++ hostProblems H all project ws

/-- `check_change`: only problems that were there before are let pass. -/
def accepted (H : Host) (all : Projects) (project : Name) (ws : List Workload) : Bool :=
  (problems H all project ws).all fun e =>
    (problems H all project ((all.lookup project).getD [])).contains e

def put (all : Projects) (project : Name) (ws : List Workload) : Projects :=
  (project, ws) :: all.filter (·.1 ≠ project)

/-- Projects come to be by changes that are accepted, with the same settings. -/
inductive Reachable (H : Host) : Projects → Prop
  | none : Reachable H []
  | change {all project ws} : Reachable H all → accepted H all project ws = true →
      Reachable H (put all project ws)

/-! ## Where connections go -/

structure Instance where
  project : Name
  workload : Name
  /-- Its address on its first network. -/
  ip : Option Nat
  running : Bool
  orphaned : Bool
  restoring : Bool
  deriving DecidableEq, Repr

inductive Target
  | registry
  | setup
  | instances (sockets : List (Nat × Nat))
  deriving DecidableEq, Repr

/-- The workload an instance is of, if it is there. -/
def workloadOf (all : Projects) (i : Instance) : Option Workload :=
  if i.orphaned then none else
  (all.lookup i.project).bind fun ws => ws.find? (·.name = i.workload)

/-- What `plan` publishes for an instance on a socket of the host. -/
def sockets (H : Host) (all : Projects) (key : Ip × Nat) (i : Instance) : List (Nat × Nat) :=
  match workloadOf all i, i.ip with
  | some w, some ip =>
    if i.restoring || !i.running then [] else
    w.ports.filterMap fun p =>
      if p.tcp && (H.on p, p.host) == key then some (ip, p.guest) else none
  | _, _ => []

/-- Whether `plan` keeps a socket for a workload, whether or not its instances run. -/
def keeps (H : Host) (w : Workload) (key : Ip × Nat) : Bool :=
  w.idle && w.ports.any fun p => p.tcp && (H.on p, p.host) == key

def kept (H : Host) (all : Projects) (key : Ip × Nat) : Bool :=
  all.any fun (_, ws) => ws.any (keeps H · key)

/-- `compute`. -/
def target (H : Host) (all : Projects) (live : List Instance) (key : Ip × Nat) : Target :=
  if H.setup = some key then .setup
  else if H.registry = some key then .registry
  else .instances (live.flatMap (sockets H all key))

/-! ## Theorems -/

theorem overlap_comm (a b : Ip) : overlap a b = overlap b a := by
  unfold overlap
  rw [BEq.comm (a := a)]
  cases a.isAny <;> cases b.isAny <;> simp

/-- What is so if there are no problems. -/
structure Fine (H : Host) (all : Projects) (project : Name) (ws : List Workload) : Prop where
  tcp : ∀ e ∈ entries ws, e.2.2.tcp = true
  distinct : (entries ws).Pairwise fun a b => a.2.2.host ≠ b.2.2.host
  privileged : ∀ e ∈ entries ws, H.first ≤ e.2.2.host
  registry : ∀ e ∈ entries ws, clash H e.2.2 H.registry = false
  setup : ∀ e ∈ entries ws, clash H e.2.2 H.setup = false
  others : ∀ q ∈ all, q.1 ≠ project → ∀ e ∈ entries ws, ∀ e' ∈ entries q.2,
    clash H e.2.2 (some (H.on e'.2.2, e'.2.2.host)) = false

theorem ownProblems_nil {es : List Entry} {seen : List ((Nat × Bool) × Name)}
    (h : ownProblems es seen = []) : (∀ e ∈ es, e.2.2.tcp = true) ∧
      es.Pairwise (fun a b => a.2.2.host ≠ b.2.2.host) ∧
      ∀ e ∈ es, seen.lookup (e.2.2.host, true) = none := by
  induction es generalizing seen with
  | nil => simp
  | cons e es ih =>
    obtain ⟨w, i, p⟩ := e
    simp only [ownProblems, List.append_eq_nil_iff] at h
    obtain ⟨⟨h1, h2⟩, h3⟩ := h
    have htcp : p.tcp = true := by
      cases hp : p.tcp with
      | true => rfl
      | false => simp [hp] at h1
    rw [htcp] at h2 h3
    have h2 : seen.lookup (p.host, true) = none := by
      split at h2
      · simp at h2
      · assumption
    obtain ⟨i1, i2, i3⟩ := ih h3
    have hne : ∀ e ∈ es, p.host ≠ e.2.2.host ∧ seen.lookup (e.2.2.host, true) = none := by
      intro e he
      have := i3 e he
      rw [List.lookup_cons] at this
      split at this
      · simp at this
      · rename_i hb; exact ⟨fun h => by simp [h] at hb, this⟩
    refine ⟨?_, List.pairwise_cons.mpr ⟨fun e he => (hne e he).1, i2⟩, ?_⟩
    · intro e he
      rcases List.mem_cons.mp he with rfl | he
      · exact htcp
      · exact i1 e he
    · intro e he
      rcases List.mem_cons.mp he with rfl | he
      · exact h2
      · exact (hne e he).2

theorem fine_of_nil {H : Host} {all : Projects} {project : Name} {ws : List Workload}
    (h : problems H all project ws = []) : Fine H all project ws := by
  obtain ⟨h1, h2⟩ := List.append_eq_nil_iff.mp h
  obtain ⟨h3, h4, _⟩ := ownProblems_nil h1
  have h5 : ∀ e ∈ entries ws, H.first ≤ e.2.2.host ∧ clash H e.2.2 H.registry = false ∧
      clash H e.2.2 H.setup = false ∧ ∀ q ∈ all, q.1 ≠ project → ∀ e' ∈ entries q.2,
        clash H e.2.2 (some (H.on e'.2.2, e'.2.2.host)) = false := by
    intro e he
    obtain ⟨w, i, p⟩ := e
    have := List.flatMap_eq_nil_iff.mp h2 _ he
    simp only [List.append_eq_nil_iff] at this
    obtain ⟨⟨⟨a, b⟩, c⟩, d⟩ := this
    have when {b : Bool} {x : Problem} (h : (if b then [x] else []) = []) : b = false := by
      cases b <;> simp_all
    refine ⟨by simpa using when a, when b, when c, fun q hq hne e' he' => ?_⟩
    split at d
    · simp at d
    · rename_i hfind
      have := List.find?_eq_none.mp hfind (q.1, e') (List.mem_flatMap.mpr
        ⟨q, List.mem_filter.mpr ⟨hq, by simpa using hne⟩, List.mem_map_of_mem he'⟩)
      simpa using this
  exact ⟨h3, h4, fun e he => (h5 e he).1, fun e he => (h5 e he).2.1, fun e he => (h5 e he).2.2.1,
    fun q hq hne e he e' he' => (h5 e he).2.2.2 q hq hne e' he'⟩

theorem nil_of_fine {H : Host} {all : Projects} {project : Name} {ws : List Workload}
    (h : Fine H all project ws) : problems H all project ws = [] := by
  refine List.append_eq_nil_iff.mpr ⟨?_, List.flatMap_eq_nil_iff.mpr fun e he => ?_⟩
  · have key : ∀ (es : List Entry) (seen : List ((Nat × Bool) × Name)),
        (∀ e ∈ es, e.2.2.tcp = true) → es.Pairwise (fun a b => a.2.2.host ≠ b.2.2.host) →
        (∀ e ∈ es, seen.lookup (e.2.2.host, true) = none) → ownProblems es seen = [] := by
      intro es
      induction es with
      | nil => intros; rfl
      | cons e es ih =>
        intro seen h1 h2 h3
        obtain ⟨w, i, p⟩ := e
        have htcp : p.tcp = true := h1 _ List.mem_cons_self
        have h4 : seen.lookup (p.host, true) = none := h3 _ (List.mem_cons_self)
        obtain ⟨h5, h6⟩ := List.pairwise_cons.mp h2
        simp only [ownProblems, htcp, h4, ↓reduceIte, List.nil_append]
        refine ih _ (fun e he => h1 e (by simp [he])) h6 fun e he => ?_
        have hne : ¬ e.2.2.host = p.host := fun h => h5 e he h.symm
        rw [List.lookup_cons, show ((e.2.2.host, true) == (p.host, true)) = false by simp [hne]]
        exact h3 e (by simp [he])
    exact key _ _ h.tcp h.distinct (by simp)
  · obtain ⟨w, i, p⟩ := e
    have h1 := h.privileged _ he
    have h2 := h.registry _ he
    have h3 := h.setup _ he
    simp only at h1 h2 h3
    simp only [h2, h3, show decide (p.host < H.first) = false by simpa using h1, Bool.false_eq_true,
      ↓reduceIte, List.nil_append]
    split
    · rename_i hfind
      have h4 := List.find?_some hfind
      obtain ⟨q, hq, hm⟩ := List.mem_flatMap.mp (List.mem_of_find?_eq_some hfind)
      obtain ⟨hq, hne⟩ := List.mem_filter.mp hq
      obtain ⟨e', he', heq⟩ := List.mem_map.mp hm
      simp only [Prod.mk.injEq] at heq
      obtain ⟨_, rfl⟩ := heq
      have := h.others q hq (by simpa using hne) _ he _ he'
      simp only at this h4
      rw [this] at h4; cases h4
    · rfl

/-- No project has problems. -/
def Clean (H : Host) (all : Projects) : Prop := ∀ q ∈ all, Fine H all q.1 q.2

theorem clash_comm {H : Host} {p q : Port} :
    clash H p (some (H.on q, q.host)) = clash H q (some (H.on p, p.host)) := by
  simp only [clash, Option.any_some]
  rw [overlap_comm, BEq.comm (a := p.host)]

theorem lookup_mem {all : Projects} {q : Name} {ws : List Workload} (h : all.lookup q = some ws) :
    (q, ws) ∈ all := by
  induction all with
  | nil => simp at h
  | cons a all ih =>
    rw [List.lookup_cons] at h
    split at h
    · rename_i hb
      obtain rfl := Option.some.inj h
      rw [show q = a.1 by simpa using hb]
      exact List.mem_cons_self
    · exact List.mem_cons_of_mem _ (ih h)

theorem reachable_clean {H : Host} {all : Projects} (h : Reachable H all) :
    Clean H all ∧ (all.map (·.1)).Nodup := by
  induction h with
  | none => exact ⟨by simp [Clean], by simp⟩
  | @change all project ws _ hacc ih =>
    obtain ⟨ih, hnodup⟩ := ih
    -- There were no problems that could be let pass.
    have hold : problems H all project ((all.lookup project).getD []) = [] := by
      cases hl : all.lookup project with
      | none => rfl
      | some ws => exact nil_of_fine (ih _ (lookup_mem hl))
    have hnew : Fine H all project ws := by
      refine fine_of_nil (List.eq_nil_iff_forall_not_mem.mpr fun e he => ?_)
      have := List.all_eq_true.mp hacc e he
      rw [hold] at this; simp at this
    refine ⟨fun q hq => ?_, ?_⟩
    · rcases List.mem_cons.mp hq with rfl | hq
      · refine { hnew with others := fun q hq hne => ?_ }
        rcases List.mem_cons.mp hq with rfl | hq
        · exact absurd rfl hne
        · exact hnew.others q (List.mem_filter.mp hq).1 hne
      · obtain ⟨hq, hne⟩ := List.mem_filter.mp hq
        have hne : q.1 ≠ project := by simpa using hne
        refine { ih q hq with others := fun r hr hrne e he e' he' => ?_ }
        rcases List.mem_cons.mp hr with rfl | hr
        · rw [clash_comm]; exact hnew.others q hq hne e' he' e he
        · exact (ih q hq).others r (List.mem_filter.mp hr).1 hrne e he e' he'
    · simp only [put, List.map_cons, List.nodup_cons]
      refine ⟨fun hm => ?_, (List.filter_sublist.map _).nodup hnodup⟩
      obtain ⟨q, hq, h⟩ := List.mem_map.mp hm
      have := (List.mem_filter.mp hq).2
      simp [h] at this

theorem unique_of_pairwise {f : α → β} {l : List α} (h : l.Pairwise fun a b => f a ≠ f b) {a b : α}
    (ha : a ∈ l) (hb : b ∈ l) (hab : f a = f b) : a = b := by
  induction l with
  | nil => simp at ha
  | cons x l ih =>
    obtain ⟨h1, h2⟩ := List.pairwise_cons.mp h
    rcases List.mem_cons.mp ha with rfl | h3 <;> rcases List.mem_cons.mp hb with rfl | h4
    · rfl
    · exact absurd hab (h1 _ h4)
    · exact absurd hab.symm (h1 _ h3)
    · exact ih h2 h3 h4

/-- **No two published ports clash**, whatever was changed before: neither those of
different projects, nor of one. -/
theorem no_clash {H : Host} {all : Projects} (h : Reachable H all) {q q' : Name × List Workload}
    (hq : q ∈ all) (hq' : q' ∈ all) {e e' : Entry} (he : e ∈ entries q.2) (he' : e' ∈ entries q'.2)
    (hc : clash H e.2.2 (some (H.on e'.2.2, e'.2.2.host)) = true) : q = q' ∧ e = e' := by
  obtain ⟨hclean, hnodup⟩ := reachable_clean h
  by_cases hne : q'.1 = q.1
  · obtain rfl : q = q' := unique_of_pairwise (List.pairwise_map.mp hnodup) hq hq' hne.symm
    simp only [clash, Option.any_some, Bool.and_eq_true, beq_iff_eq] at hc
    exact ⟨rfl, unique_of_pairwise (f := fun e : Entry => e.2.2.host) (hclean q hq).distinct he he' hc.1⟩
  · have := (hclean q hq).others q' hq' hne e he e' he'
    rw [this] at hc; cases hc

/-- **Nor does one clash with the daemon's own**, which would take its place. -/
theorem no_clash_own {H : Host} {all : Projects} (h : Reachable H all) {q : Name × List Workload}
    (hq : q ∈ all) {e : Entry} (he : e ∈ entries q.2) :
    clash H e.2.2 H.registry = false ∧ clash H e.2.2 H.setup = false ∧ H.first ≤ e.2.2.host :=
  have := (reachable_clean h).1 q hq
  ⟨this.registry e he, this.setup e he, this.privileged e he⟩

theorem mem_entries {ws : List Workload} {w : Workload} {p : Port} (hw : w ∈ ws) (hp : p ∈ w.ports) :
    ∃ i, (w.name, i, p) ∈ entries ws := by
  obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hp
  exact ⟨i, List.mem_flatMap.mpr ⟨w, hw, List.mem_map.mpr
    ⟨(w.ports[i], i), List.mem_zipIdx_iff_getElem?.mpr (by simp [hi]), rfl⟩⟩⟩

/-- **A connection to a published port gets only to a running instance of a workload
that is there and publishes it**, on the port it says. -/
theorem leads_to {H : Host} {all : Projects} {key : Ip × Nat} {i : Instance} {s : Nat × Nat} :
    s ∈ sockets H all key i ↔ i.running = true ∧ i.orphaned = false ∧ i.restoring = false ∧
      i.ip = some s.1 ∧ ∃ w p, workloadOf all i = some w ∧ p ∈ w.ports ∧ p.tcp = true ∧
        (H.on p, p.host) = key ∧ p.guest = s.2 := by
  unfold sockets
  obtain ⟨a, g⟩ := s
  constructor
  · intro h
    split at h
    · rename_i w ip hw hip
      split at h
      · simp at h
      · rename_i hr
        obtain ⟨p, hp, hs⟩ := List.mem_filterMap.mp h
        split at hs
        · rename_i hc
          simp only [Bool.or_eq_true, Bool.not_eq_true', not_or, Bool.not_eq_true,
            Bool.not_eq_false] at hr
          simp only [Option.some.injEq, Prod.mk.injEq] at hs
          obtain ⟨rfl, rfl⟩ := hs
          simp only [Bool.and_eq_true, beq_iff_eq] at hc
          have ho : i.orphaned = false := by
            cases ho : i.orphaned with
            | false => rfl
            | true => simp [workloadOf, ho] at hw
          exact ⟨hr.2, ho, hr.1, hip, w, p, hw, hp, hc.1, hc.2, rfl⟩
        · simp at hs
    · simp at h
  · rintro ⟨h1, h2, h3, h4, w, p, hw, hp, ht, hk, rfl⟩
    simp only at h4
    simp only [hw, h4, h1, h3, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
    exact List.mem_filterMap.mpr ⟨p, hp, by simp [ht, hk]⟩

/-- **All connections to a port go to one workload**, of one project, and there to one
port. -/
theorem one_workload {H : Host} {all : Projects} (h : Reachable H all) {key : Ip × Nat}
    {i i' : Instance} {s s' : Nat × Nat} (hs : s ∈ sockets H all key i)
    (hs' : s' ∈ sockets H all key i') :
    i.project = i'.project ∧ i.workload = i'.workload ∧ s.2 = s'.2 := by
  obtain ⟨_, ho, _, _, w, p, hw, hp, _, hk, hg⟩ := leads_to.mp hs
  obtain ⟨_, ho', _, _, w', p', hw', hp', _, hk', hg'⟩ := leads_to.mp hs'
  simp only [workloadOf, ho, ho', Bool.false_eq_true, ↓reduceIte] at hw hw'
  obtain ⟨ws, hl, hf⟩ := Option.bind_eq_some_iff.mp hw
  obtain ⟨ws', hl', hf'⟩ := Option.bind_eq_some_iff.mp hw'
  obtain ⟨n, he⟩ := mem_entries (List.mem_of_find?_eq_some hf) hp
  obtain ⟨n', he'⟩ := mem_entries (List.mem_of_find?_eq_some hf') hp'
  have hc : clash H p (some (H.on p', p'.host)) = true := by
    obtain ⟨h1, h2⟩ := Prod.mk.injEq .. ▸ (hk.trans hk'.symm)
    simp [clash, overlap, h1, h2]
  obtain ⟨h1, h2⟩ := no_clash h (lookup_mem hl) (lookup_mem hl') he he' hc
  simp only [Prod.mk.injEq] at h1 h2
  have e1 := List.find?_some hf
  have e2 := List.find?_some hf'
  simp only [decide_eq_true_eq] at e1 e2
  exact ⟨h1.1, by rw [← e1, ← e2, h2.1], by rw [← hg, ← hg', h2.2.2]⟩

/-- **The workload that a connection wakes is the one that it then gets to.** -/
theorem wakes_its_own {H : Host} {all : Projects} (h : Reachable H all) {key : Ip × Nat}
    {project : Name} {ws : List Workload} {w : Workload} (hp : (project, ws) ∈ all) (hw : w ∈ ws)
    (hk : keeps H w key = true) {i : Instance} {s : Nat × Nat} (hs : s ∈ sockets H all key i) :
    i.project = project ∧ i.workload = w.name := by
  obtain ⟨_, ho, _, _, w', p', hw', hp', _, hk', _⟩ := leads_to.mp hs
  simp only [workloadOf, ho, Bool.false_eq_true, ↓reduceIte] at hw'
  obtain ⟨ws', hl', hf'⟩ := Option.bind_eq_some_iff.mp hw'
  simp only [keeps, Bool.and_eq_true, List.any_eq_true, beq_iff_eq] at hk
  obtain ⟨_, p, hpp, _, hkp⟩ := hk
  obtain ⟨n, he⟩ := mem_entries hw hpp
  obtain ⟨n', he'⟩ := mem_entries (List.mem_of_find?_eq_some hf') hp'
  have hc : clash H p (some (H.on p', p'.host)) = true := by
    obtain ⟨h1, h2⟩ := Prod.mk.injEq .. ▸ (hkp.trans hk'.symm)
    simp [clash, overlap, h1, h2]
  obtain ⟨h1, h2⟩ := no_clash h hp (lookup_mem hl') he he' hc
  simp only [Prod.mk.injEq] at h1 h2
  have e := List.find?_some hf'
  simp only [decide_eq_true_eq] at e
  exact ⟨h1.1.symm, by rw [← e, h2.1]⟩

end Ownlab.Published
