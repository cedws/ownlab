import Ownlab.Firewall

/-!
# Projects' policies (`Policy::effective` in `ownlab-api/src/policy.rs`)

What a policy's rules allow each workload. This starts from rules that are read;
`PolicyText.lean` is about their text.
-/

namespace Ownlab.Policy

open Firewall (Proto)

/-- A workload, database, or bucket. -/
abbrev Name := String

/-- `PortSpec`. -/
structure Port where
  port : Nat
  proto : Proto
  deriving DecidableEq, Repr

inductive Access | read | write | readWrite
  deriving DecidableEq, Repr

inductive Group
  | all
  | names (ns : List Name)
  deriving DecidableEq, Repr

/-- Egress rules are kept as they are written; they are only compared here. -/
abbrev EgressText := String

inductive Target
  /-- No ports: any port. -/
  | group (g : Group) (ports : List Port)
  | internet (targets : List EgressText)
  | bucket (b : Name) (access : Access)
  deriving DecidableEq, Repr

structure Rule where
  src : Group
  dst : Target
  /-- `<->`. -/
  both : Bool := false
  deriving DecidableEq, Repr

/-- A connection a workload may open; no port means any. -/
structure Flow where
  to : Name
  port : Option Port
  deriving DecidableEq, Repr

structure Grant where
  bucket : Name
  access : Access
  deriving DecidableEq, Repr

structure Effective where
  flows : List Flow
  egress : List EgressText
  buckets : List Grant
  deriving DecidableEq, Repr

/-! ## The computation -/

def Group.members (all : List Name) : Group → List Name
  | .all => all
  | .names ns => ns

/-- The pairs a rule for a group joins, in the order it does. -/
def pairs (endpoints : List Name) (src dst : Group) (both : Bool) : List (Name × Name) :=
  let ps := (src.members endpoints).flatMap fun a => (dst.members endpoints).map fun b => (a, b)
  if both then ps.flatMap fun (a, b) => [(a, b), (b, a)] else ps

def flowsTo (b : Name) (ports : List Port) : List Flow :=
  if ports.isEmpty then [⟨b, none⟩] else ports.map fun p => ⟨b, some p⟩

/-- What a rule adds to `a`'s flows. -/
def ruleFlows (endpoints : List Name) (a : Name) (r : Rule) : List Flow :=
  match r.dst with
  | .group g ports =>
    (pairs endpoints r.src g r.both).flatMap fun (a', b) =>
      if endpoints.contains b && a' == a then flowsTo b ports else []
  | _ => []

def ruleEgress (endpoints : List Name) (a : Name) (r : Rule) : List EgressText :=
  match r.dst with
  | .internet targets => ((r.src.members endpoints).filter (· == a)).flatMap fun _ => targets
  | _ => []

/-- `grant`'s `merge`. -/
def Access.merge (a b : Access) : Access := if a = b then a else .readWrite

/-- `grant`. -/
def grant (b : Name) (access : Access) : List Grant → List Grant
  | [] => [⟨b, access⟩]
  | g :: gs => if g.bucket = b then { g with access := g.access.merge access } :: gs
    else g :: grant b access gs

def ruleBuckets (endpoints : List Name) (a : Name) (gs : List Grant) (r : Rule) : List Grant :=
  match r.dst with
  | .bucket b access =>
    ((r.src.members endpoints).filter (· == a)).foldl (fun gs _ => grant b access gs) gs
  | _ => gs

/-- Flows sort by name, then port: none first, then by number and protocol. -/
def Flow.le (a b : Flow) : Bool :=
  let port (f : Flow) := match f.port with
    | none => []
    | some p => [p.port, p.proto.number]
  decide (a.to < b.to) || (a.to == b.to && decide (port a ≤ port b))

/-- What the policy allows `a`, which is one of `endpoints`. -/
def effective (rules : List Rule) (endpoints : List Name) (a : Name) : Effective where
  flows := ((rules.flatMap (ruleFlows endpoints a)).eraseDups).mergeSort Flow.le
  egress := (rules.flatMap (ruleEgress endpoints a)).eraseDups
  buckets := rules.foldl (ruleBuckets endpoints a) []

/-! ## What the text means -/

/-- `a` is in the group. -/
def Group.Has (endpoints : List Name) (g : Group) (a : Name) : Prop := a ∈ g.members endpoints

/-- The ports of a rule cover the port; a rule without ports covers any. -/
def Covers (ports : List Port) (port : Option Port) : Prop :=
  (ports = [] ∧ port = none) ∨ ∃ p ∈ ports, port = some p

/-- A line of the policy lets `a` connect to `b`: it says `a -> b`, or `b <-> a`. -/
def Rule.Permits (endpoints : List Name) (r : Rule) (a b : Name) (port : Option Port) : Prop :=
  ∃ g ports, r.dst = .group g ports ∧ Covers ports port ∧
    ((r.src.Has endpoints a ∧ g.Has endpoints b) ∨
      (r.both = true ∧ r.src.Has endpoints b ∧ g.Has endpoints a))

theorem mem_pairs {eps : List Name} {s d : Group} {both : Bool} {a b : Name} :
    (a, b) ∈ pairs eps s d both ↔
      (s.Has eps a ∧ d.Has eps b) ∨ (both = true ∧ s.Has eps b ∧ d.Has eps a) := by
  unfold pairs Group.Has
  cases both <;> simp <;> grind

theorem mem_flowsTo {b : Name} {ports : List Port} {f : Flow} :
    f ∈ flowsTo b ports ↔ f.to = b ∧ Covers ports f.port := by
  obtain ⟨to, port⟩ := f
  cases ports <;> simp [flowsTo, Covers] <;> grind

theorem mem_ruleFlows {eps : List Name} {a : Name} {r : Rule} {f : Flow} :
    f ∈ ruleFlows eps a r ↔ f.to ∈ eps ∧ r.Permits eps a f.to f.port := by
  unfold ruleFlows Rule.Permits
  split
  · rename_i g ports h
    simp only [List.mem_flatMap, Prod.exists, h, Target.group.injEq]
    constructor
    · rintro ⟨a', b, hp, hf⟩
      split at hf
      · rename_i hc
        simp only [Bool.and_eq_true, List.contains_iff_mem, beq_iff_eq] at hc
        obtain ⟨hb, rfl⟩ := hc
        obtain ⟨rfl, hcov⟩ := mem_flowsTo.mp hf
        exact ⟨hb, g, ports, ⟨rfl, rfl⟩, hcov, mem_pairs.mp hp⟩
      · simp at hf
    · rintro ⟨hb, _, _, ⟨rfl, rfl⟩, hcov, hp⟩
      exact ⟨a, f.to, mem_pairs.mpr hp, by simp [hb, mem_flowsTo, hcov]⟩
  · rename_i h
    simp only [List.not_mem_nil, false_iff, not_and, not_exists]
    exact fun _ g ports hd => absurd hd (h g ports)

/-- **A workload may open exactly the connections some line of the policy
permits**, to endpoints of the project. -/
theorem effective_flows {rules : List Rule} {eps : List Name} {a : Name} {f : Flow} :
    f ∈ (effective rules eps a).flows ↔
      f.to ∈ eps ∧ ∃ r ∈ rules, r.Permits eps a f.to f.port := by
  simp only [effective, List.mem_mergeSort, List.mem_eraseDups, List.mem_flatMap, mem_ruleFlows]
  grind

/-- **It may reach exactly the internet targets of the lines that name it.** -/
theorem effective_egress {rules : List Rule} {eps : List Name} {a : Name} {t : EgressText} :
    t ∈ (effective rules eps a).egress ↔
      ∃ r ∈ rules, r.src.Has eps a ∧ ∃ ts, r.dst = .internet ts ∧ t ∈ ts := by
  simp only [effective, List.mem_eraseDups, List.mem_flatMap]
  refine exists_congr fun r => and_congr_right fun _ => ?_
  unfold ruleEgress Group.Has
  split <;> simp_all

/-! ### Buckets -/

/-- What an access lets one do. -/
def Access.reads : Access → Bool
  | .read | .readWrite => true
  | .write => false

def Access.writes : Access → Bool
  | .write | .readWrite => true
  | .read => false

theorem merge_reads (a b : Access) : (a.merge b).reads = (a.reads || b.reads) := by
  cases a <;> cases b <;> rfl

theorem merge_writes (a b : Access) : (a.merge b).writes = (a.writes || b.writes) := by
  cases a <;> cases b <;> rfl

/-- Some grant for the bucket allows it. -/
def Can (does : Access → Bool) (gs : List Grant) (b : Name) : Prop :=
  ∃ g ∈ gs, g.bucket = b ∧ does g.access = true

/-- A line of the policy grants it. -/
def Rule.Grants (eps : List Name) (does : Access → Bool) (r : Rule) (a b : Name) : Prop :=
  r.src.Has eps a ∧ ∃ access, r.dst = .bucket b access ∧ does access = true

section buckets
variable {does : Access → Bool} (hd : ∀ a b, does (a.merge b) = (does a || does b))
include hd

theorem can_grant {gs : List Grant} {b b' : Name} {access : Access} :
    Can does (grant b' access gs) b ↔ Can does gs b ∨ (b' = b ∧ does access = true) := by
  induction gs with
  | nil => simp [grant, Can]
  | cons g gs ih =>
    unfold grant
    split
    · rename_i h
      simp only [Can, List.mem_cons, exists_eq_or_imp, hd, Bool.or_eq_true] at ih ⊢
      grind
    · simp only [Can, List.mem_cons, exists_eq_or_imp] at ih ⊢
      grind

theorem can_ruleBuckets {eps : List Name} {gs : List Grant} {a b : Name} {r : Rule} :
    Can does (ruleBuckets eps a gs r) b ↔ Can does gs b ∨ r.Grants eps does a b := by
  unfold ruleBuckets Rule.Grants Group.Has
  split
  · rename_i b' access h
    have go (l : List Name) (gs : List Grant) :
        Can does (l.foldl (fun gs _ => grant b' access gs) gs) b ↔
          Can does gs b ∨ (l ≠ [] ∧ b' = b ∧ does access = true) := by
      induction l generalizing gs with
      | nil => simp
      | cons x l ih => rw [List.foldl_cons, ih, can_grant hd]; grind
    rw [go]
    have : (r.src.members eps).filter (· == a) ≠ [] ↔ a ∈ r.src.members eps := by
      simp [List.filter_eq_nil_iff]
    rw [this, h]
    simp only [Target.bucket.injEq]
    grind
  · rename_i h
    simp only [iff_self_or]
    rintro ⟨_, access, hb, _⟩
    exact absurd hb (h b access)

theorem can_effective {rules : List Rule} {eps : List Name} {a b : Name} :
    Can does (effective rules eps a).buckets b ↔ ∃ r ∈ rules, r.Grants eps does a b := by
  have go (rules : List Rule) (gs : List Grant) :
      Can does (rules.foldl (ruleBuckets eps a) gs) b ↔
        Can does gs b ∨ ∃ r ∈ rules, r.Grants eps does a b := by
    induction rules generalizing gs with
    | nil => simp
    | cons r rules ih =>
      rw [List.foldl_cons, ih, can_ruleBuckets hd]
      simp only [List.mem_cons, exists_eq_or_imp, or_assoc]
  simp only [effective, go]
  simp [Can]

end buckets

/-- **A workload can read a bucket exactly if some line says so**, and likewise
write it: merging grants neither loses nor adds access. -/
theorem effective_buckets {rules : List Rule} {eps : List Name} {a b : Name} :
    (Can Access.reads (effective rules eps a).buckets b ↔
      ∃ r ∈ rules, r.Grants eps Access.reads a b) ∧
    (Can Access.writes (effective rules eps a).buckets b ↔
      ∃ r ∈ rules, r.Grants eps Access.writes a b) :=
  ⟨can_effective merge_reads, can_effective merge_writes⟩

/-- Each bucket has at most one grant. -/
theorem effective_buckets_once {rules : List Rule} {eps : List Name} {a : Name} :
    ((effective rules eps a).buckets.map (·.bucket)).Nodup := by
  have hg {gs : List Grant} {b : Name} {access : Access} (h : (gs.map (·.bucket)).Nodup) :
      ((grant b access gs).map (·.bucket)).Nodup ∧
        ∀ x ∈ (grant b access gs).map (·.bucket), x ∈ gs.map (·.bucket) ∨ x = b := by
    induction gs with
    | nil => simp [grant]
    | cons g gs ih =>
      simp only [List.map_cons, List.nodup_cons] at h
      obtain ⟨h1, h2⟩ := ih h.2
      unfold grant
      split
      · simp only [List.map_cons, List.nodup_cons]
        exact ⟨h, by simp; grind⟩
      · simp only [List.map_cons, List.nodup_cons, List.mem_cons]
        grind
  have hr {gs : List Grant} {r : Rule} (h : (gs.map (·.bucket)).Nodup) :
      ((ruleBuckets eps a gs r).map (·.bucket)).Nodup := by
    unfold ruleBuckets
    split
    · rename_i b access _
      generalize (r.src.members eps).filter (· == a) = l
      induction l generalizing gs with
      | nil => exact h
      | cons x l ih => exact ih (hg h).1
    · exact h
  have go (rules : List Rule) (gs : List Grant) (h : (gs.map (·.bucket)).Nodup) :
      ((rules.foldl (ruleBuckets eps a) gs).map (·.bucket)).Nodup := by
    induction rules generalizing gs with
    | nil => exact h
    | cons r rules ih => exact ih _ (hr h)
  exact go rules [] (by simp)

end Ownlab.Policy
