import Ownlab.Instances
import Ownlab.Small

/-!
# Who may connect with the tailnet (`ownlab-daemon/src/tailscale/grants.rs`)

What the tailnet's policy grants is text, written by hand. This is about how it is
read, from the strings in an entry on; that an entry is JSON of the right shape
isn't modelled.
-/

namespace Ownlab.Grants

open Firewall (Proto)

/-- `str::split_once`. -/
def splitOnce (c : Char) : List Char → Option (List Char × List Char)
  | [] => none
  | x :: xs => if x = c then some ([], xs) else (splitOnce c xs).map fun (a, b) => (x :: a, b)

/-! ## Reading -/

/-- A name, or how it starts. -/
structure Pattern where
  text : List Char
  star : Bool
  deriving DecidableEq, Repr

def Pattern.parse (s : List Char) : Option Pattern :=
  if s = [] then none else
  let p : Pattern := if s.getLast? = some '*' then ⟨s.dropLast, true⟩ else ⟨s, false⟩
  if '*' ∈ p.text then none else some p

def Pattern.matches (p : Pattern) (name : List Char) : Bool :=
  if p.star then p.text.isPrefixOf name else p.text == name

structure Workloads where
  project : Pattern
  workload : Pattern
  deriving DecidableEq, Repr

def Workloads.parse (s : List Char) : Option Workloads := do
  let (project, workload) ← match splitOnce '/' s with
    | some parts => some parts
    | none => if s = ['*'] then some (['*'], ['*']) else none
  return ⟨← Pattern.parse project, ← Pattern.parse workload⟩

/-- `u16::from_str`. -/
def parseU16 (s : List Char) : Option Nat :=
  let digits := match s with
    | '+' :: rest => rest
    | _ => s
  if digits = [] || digits.any (!·.isDigit) then none else
  let n := digits.foldl (fun n c => 10 * n + (c.toNat - '0'.toNat)) 0
  if n < 65536 then some n else none

structure Ports where
  proto : Option Proto
  first : Nat
  last : Nat
  deriving DecidableEq, Repr

def parsePort (s : List Char) : Option Nat := (parseU16 s).filter (· != 0)

/-- `*`, `80`, or `80-90`. -/
def parseRange (s : List Char) : Option (Nat × Nat) :=
  if s = ['*'] then some (1, 65535) else
  match splitOnce '-' s with
  | some (a, b) => (parsePort a).bind fun a => (parsePort b).map fun b => (a, b)
  | none => (parsePort s).map fun p => (p, p)

def parseProto (s : List Char) : Option (Option Proto × List Char) :=
  match splitOnce ':' s with
  | some (p, ports) =>
    if p = "tcp".toList then some (some .tcp, ports)
    else if p = "udp".toList then some (some .udp, ports) else none
  | none => some (none, s)

def Ports.parse (s : List Char) : Option Ports :=
  (parseProto s).bind fun (proto, ports) => (parseRange ports).bind fun (first, last) =>
    if first ≤ last then some ⟨proto, first, last⟩ else none

def Ports.has (p : Ports) (proto : Proto) (port : Nat) : Bool :=
  (p.proto.isNone || p.proto == some proto) && decide (p.first ≤ port) && decide (port ≤ p.last)

/-- Whether the text is an IPv4 address (`Ipv4Addr::from_str`). IPv6 ones have a
colon. -/
def isIpv4 (s : List Char) : Bool :=
  let parts := s.splitOn '.'
  parts.length == 4 && parts.all fun p =>
    !p.isEmpty && p.length ≤ 3 && p.all (·.isDigit) && (p.length == 1 || p.head? != some '0') &&
      ((parseU16 p).getD 256) < 256

inductive Devices
  | tag (t : List Char)
  | named (p : Pattern)
  deriving DecidableEq, Repr

def Devices.parse (s : List Char) : Option Devices :=
  if "tag:".toList.isPrefixOf s then some (.tag s)
  else if ':' ∈ s || isIpv4 s then none
  else (Pattern.parse s).map .named

structure Device where
  dnsName : List Char
  tags : List (List Char)
  deriving DecidableEq, Repr

def Device.machine (d : Device) : List Char := d.dnsName.takeWhile (· != '.')

def Devices.has : Devices → Device → Bool
  | .tag t, d => d.tags.contains t
  | .named p, d => p.matches d.machine || p.matches d.dnsName

/-! ## Entries -/

/-- An entry about what devices may reach (`Inbound`), as text. -/
structure Inbound where
  /-- All, if left out. -/
  hosts : Option (List (List Char))
  dst : List (List Char)
  ip : List (List Char)
  deriving DecidableEq, Repr

/-- And one about what workloads may reach (`Outbound`). -/
structure Outbound where
  hosts : Option (List (List Char))
  src : List (List Char)
  dst : List (List Char)
  ip : List (List Char)
  deriving DecidableEq, Repr

/-- A project and one of its workloads. -/
abbrev Workload := List Char × List Char

def Workloads.has (l : Workloads) (w : Workload) : Bool :=
  l.project.matches w.1 && l.workload.matches w.2

def onHost (hosts : Option (List Pattern)) (host : List Char) : Bool :=
  match hosts with
  | none => true
  | some hs => hs.any (·.matches host)

def readHosts : Option (List (List Char)) → Option (Option (List Pattern))
  | none => some none
  | some hs => (hs.mapM Pattern.parse).map some

/-- Any port will do if there is none. -/
def hasPort (l : List Ports) : Option (Proto × Nat) → Bool
  | none => !l.isEmpty
  | some (proto, port) => l.any (·.has proto port)

/-- What an entry allows; nothing if any part of it can't be read. -/
def Inbound.allows (e : Inbound) (host : List Char) (to : Workload) (port : Option (Proto × Nat)) :
    Bool :=
  match readHosts e.hosts, e.dst.mapM Workloads.parse, e.ip.mapM Ports.parse with
  | some hosts, some dst, some ip => onHost hosts host && dst.any (·.has to) && hasPort ip port
  | _, _, _ => false

def Outbound.allows (e : Outbound) (host : List Char) (src : Workload) (to : Device)
    (port : Option (Proto × Nat)) : Bool :=
  match readHosts e.hosts, e.src.mapM Workloads.parse, e.dst.mapM Devices.parse,
    e.ip.mapM Ports.parse with
  | some hosts, some srcs, some dst, some ip =>
    onHost hosts host && srcs.any (·.has src) && dst.any (·.has to) && hasPort ip port
  | _, _, _, _ => false

/-- `may_enter`. -/
def mayEnter (es : List Inbound) (host : List Char) (to : Workload) (port : Option (Proto × Nat)) :
    Bool := es.any (·.allows host to port)

/-- `may_reach`. -/
def mayReach (es : List Outbound) (host : List Char) (src : Workload) (to : Device)
    (port : Option (Proto × Nat)) : Bool := es.any (·.allows host src to port)

/-! ## What patterns mean -/

theorem parse_star {s : List Char} :
    Pattern.parse (s ++ ['*']) = if '*' ∈ s then none else some ⟨s, true⟩ := by
  simp [Pattern.parse]

theorem parse_plain {s : List Char} (h : '*' ∉ s) :
    Pattern.parse s = if s = [] then none else some ⟨s, false⟩ := by
  have hl : s.getLast? ≠ some '*' := fun hc => h (List.mem_of_getLast? hc)
  simp [Pattern.parse, hl, h]

/-- **Without a star, a pattern matches one name only.** -/
theorem plain_matches {s n : List Char} {p : Pattern} (h : '*' ∉ s)
    (hp : Pattern.parse s = some p) : p.matches n = true ↔ n = s := by
  rw [parse_plain h] at hp
  split at hp
  · simp at hp
  · cases hp; simp only [Pattern.matches, Bool.false_eq_true, ↓reduceIte, beq_iff_eq]; exact eq_comm

/-- **With one, names that start so.** It can only be at the end. -/
theorem star_matches {s n : List Char} {p : Pattern}
    (hp : Pattern.parse (s ++ ['*']) = some p) : p.matches n = true ↔ s <+: n := by
  rw [parse_star] at hp
  split at hp
  · simp at hp
  · cases hp; simp [Pattern.matches]

theorem splitOnce_append {c : Char} {a b : List Char} (h : c ∉ a) :
    splitOnce c (a ++ c :: b) = some (a, b) := by
  induction a with
  | nil => simp [splitOnce]
  | cons x xs ih =>
    simp only [List.mem_cons, not_or] at h
    simp [splitOnce, Ne.symm h.1, ih h.2]

/-- **`project/workload` is that workload and no other.** -/
theorem workload_exact {project workload : List Char} {l : Workloads} {w : Workload}
    (h1 : '/' ∉ project) (h2 : '*' ∉ project) (h3 : '*' ∉ workload)
    (hl : Workloads.parse (project ++ '/' :: workload) = some l) :
    l.has w = true ↔ w = (project, workload) := by
  simp only [Workloads.parse, splitOnce_append h1, Option.bind_eq_bind, Option.bind_some,
    Option.pure_def, Option.bind_eq_some_iff, Option.some.injEq] at hl
  obtain ⟨p, hp, q, hq, rfl⟩ := hl
  simp only [Workloads.has, Bool.and_eq_true, plain_matches h2 hp, plain_matches h3 hq,
    Prod.ext_iff]

/-! ## Ports -/

theorem parsePort_valid {s : List Char} {n : Nat} (h : parsePort s = some n) :
    1 ≤ n ∧ n ≤ 65535 := by
  obtain ⟨h1, h2⟩ := Option.filter_eq_some_iff.mp h
  have : n < 65536 := by unfold parseU16 at h1; grind
  simp only [bne_iff_ne, ne_eq] at h2
  omega

/-- **Ports are ones that exist**, so nothing is granted by a range that is empty
or starts at 0. -/
theorem ports_valid {s : List Char} {p : Ports} (h : Ports.parse s = some p) :
    1 ≤ p.first ∧ p.first ≤ p.last ∧ p.last ≤ 65535 := by
  simp only [Ports.parse, Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨proto, ports, _, first, last, hr, h⟩ := h
  have hr : 1 ≤ first ∧ last ≤ 65535 := by
    unfold parseRange at hr
    split at hr
    · cases hr; decide
    · split at hr
      · simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff, Prod.mk.injEq] at hr
        obtain ⟨a, ha, b, hb, rfl, rfl⟩ := hr
        exact ⟨(parsePort_valid ha).1, (parsePort_valid hb).2⟩
      · simp only [Option.map_eq_some_iff, Prod.mk.injEq] at hr
        obtain ⟨a, ha, rfl, rfl⟩ := hr
        exact parsePort_valid ha
  split at h
  · cases h; exact ⟨hr.1, ‹_›, hr.2⟩
  · simp at h

/-! ## Entries -/

theorem mem_mapM {f : α → Option β} {l : List α} {bs : List β} (h : l.mapM f = some bs) {b : β}
    (hb : b ∈ bs) : ∃ a ∈ l, f a = some b := by
  induction l generalizing bs with
  | nil => simp at h; subst h; simp at hb
  | cons a l ih =>
    simp only [List.mapM_cons, Option.bind_eq_bind, Option.pure_def, Option.bind_eq_some_iff,
      Option.some.injEq] at h
    obtain ⟨x, hx, xs, hxs, rfl⟩ := h
    rcases List.mem_cons.mp hb with rfl | hb
    · exact ⟨a, List.mem_cons_self, hx⟩
    · obtain ⟨a', ha, h⟩ := ih hxs hb
      exact ⟨a', List.mem_cons_of_mem _ ha, h⟩

theorem mapM_none {f : α → Option β} {l : List α} {a : α} (ha : a ∈ l) (hf : f a = none) :
    l.mapM f = none := by
  induction l with
  | nil => simp at ha
  | cons x l ih =>
    simp only [List.mapM_cons, Option.bind_eq_bind]
    rcases List.mem_cons.mp ha with rfl | ha
    · simp [hf]
    · simp [ih ha]

/-- **A mistake anywhere in an entry voids all of it**: it may have been meant to
limit it. -/
theorem mistakes_void {e : Inbound} {host : List Char} {to : Workload} {port : Option (Proto × Nat)}
    (h : (∃ s ∈ e.dst, Workloads.parse s = none) ∨ (∃ s ∈ e.ip, Ports.parse s = none) ∨
      ∃ hs, e.hosts = some hs ∧ ∃ s ∈ hs, Pattern.parse s = none) :
    e.allows host to port = false := by
  unfold Inbound.allows
  split
  · rename_i hosts dst ip h1 h2 h3
    exfalso
    rcases h with ⟨s, hs, hn⟩ | ⟨s, hs, hn⟩ | ⟨hs, he, s, hs', hn⟩
    · simp [mapM_none hs hn] at h2
    · simp [mapM_none hs hn] at h3
    · simp [readHosts, he, mapM_none hs' hn] at h1
  · rfl

/-- **Who gets in was let in by an entry** for the host, one of whose lines names
the workload, and one the port. -/
theorem enter_granted {es : List Inbound} {host : List Char} {to : Workload} {proto : Proto}
    {port : Nat} (h : mayEnter es host to (some (proto, port)) = true) :
    ∃ e ∈ es, (∃ s ∈ e.dst, ∃ l, Workloads.parse s = some l ∧ l.has to = true) ∧
      (∃ s ∈ e.ip, ∃ p, Ports.parse s = some p ∧ p.has proto port = true) ∧
      ∀ hs, e.hosts = some hs → ∃ s ∈ hs, ∃ p, Pattern.parse s = some p ∧ p.matches host = true := by
  obtain ⟨e, he, h⟩ := List.any_eq_true.mp h
  refine ⟨e, he, ?_⟩
  unfold Inbound.allows at h
  split at h
  · rename_i hosts dst ip h1 h2 h3
    simp only [Bool.and_eq_true, hasPort, List.any_eq_true] at h
    obtain ⟨⟨hh, l, hl, hl'⟩, p, hp, hp'⟩ := h
    refine ⟨?_, ?_, fun hs hhs => ?_⟩
    · obtain ⟨s, hs, h⟩ := mem_mapM h2 hl
      exact ⟨s, hs, l, h, hl'⟩
    · obtain ⟨s, hs, h⟩ := mem_mapM h3 hp
      exact ⟨s, hs, p, h, hp'⟩
    · simp only [readHosts, hhs, Option.map_eq_some_iff] at h1
      obtain ⟨ps, hps, rfl⟩ := h1
      obtain ⟨q, hq, hq'⟩ := List.any_eq_true.mp hh
      obtain ⟨s, hs, h⟩ := mem_mapM hps hq
      exact ⟨s, hs, q, h, hq'⟩
  · simp at h

/-- The same for what workloads reach. -/
theorem reach_granted {es : List Outbound} {host : List Char} {src : Workload} {to : Device}
    {proto : Proto} {port : Nat} (h : mayReach es host src to (some (proto, port)) = true) :
    ∃ e ∈ es, (∃ s ∈ e.src, ∃ l, Workloads.parse s = some l ∧ l.has src = true) ∧
      (∃ s ∈ e.dst, ∃ d, Devices.parse s = some d ∧ d.has to = true) ∧
      ∃ s ∈ e.ip, ∃ p, Ports.parse s = some p ∧ p.has proto port = true := by
  obtain ⟨e, he, h⟩ := List.any_eq_true.mp h
  refine ⟨e, he, ?_⟩
  unfold Outbound.allows at h
  split at h
  · rename_i hosts srcs dst ip h1 h2 h3 h4
    simp only [Bool.and_eq_true, hasPort, List.any_eq_true] at h
    obtain ⟨⟨⟨_, l, hl, hl'⟩, d, hd, hd'⟩, p, hp, hp'⟩ := h
    obtain ⟨s, hs, h⟩ := mem_mapM h2 hl
    obtain ⟨t, ht, h'⟩ := mem_mapM h3 hd
    obtain ⟨u, hu, h''⟩ := mem_mapM h4 hp
    exact ⟨⟨s, hs, l, h, hl'⟩, ⟨t, ht, d, h', hd'⟩, u, hu, p, h'', hp'⟩
  · simp at h

/-- **A device's name resolves for a workload that may reach it** on some port. -/
theorem reach_resolves {es : List Outbound} {host : List Char} {src : Workload} {to : Device}
    {port : Proto × Nat} (h : mayReach es host src to (some port) = true) :
    mayReach es host src to none = true := by
  obtain ⟨e, he, h⟩ := List.any_eq_true.mp h
  refine List.any_eq_true.mpr ⟨e, he, ?_⟩
  unfold Outbound.allows at h ⊢
  split at h
  · simp only [Bool.and_eq_true] at h ⊢
    refine ⟨h.1, ?_⟩
    simp only [hasPort, List.any_eq_true] at h
    obtain ⟨_, p, hp, _⟩ := h
    simp [hasPort, List.ne_nil_of_mem hp]
  · simp at h

/-! ## Connections -/

open Daemon

/-- `workload_at`. -/
def workloadAt (live : List Instance) (ip : Nat) : Option Workload :=
  (live.find? fun i => !i.orphaned && i.nets.any (·.ip6 == some ip)).map fun i =>
    (i.project.toList, i.workload.toList)

/-- `decide`, for a connection from the tailnet: what is granted to the device
that opens it is an input. -/
def decideIn (live : List Instance) (es : List Inbound) (host : List Char) (dst : Nat)
    (port : Proto × Nat) : Bool :=
  match workloadAt live dst with
  | some to => mayEnter es host to (some port)
  | none => false

/-- **A device only gets to an instance of a workload it was granted**, whichever
live instance has the address. -/
theorem enter_instance {live : List Instance} {es : List Inbound} {host : List Char} {dst : Nat}
    {port : Proto × Nat} (hl : Reachable live) (h : decideIn live es host dst port = true)
    {i : Instance} (hi : i ∈ live) (hd : i.Has6 dst) :
    i.orphaned = false ∧ mayEnter es host (i.project.toList, i.workload.toList) (some port) = true := by
  unfold decideIn workloadAt at h
  split at h
  · rename_i to hto
    obtain ⟨j, hj, rfl⟩ := Option.map_eq_some_iff.mp hto
    have hj' := List.find?_some hj
    simp only [Bool.and_eq_true, Bool.not_eq_true', List.any_eq_true, beq_iff_eq] at hj'
    obtain ⟨ho, b, hb, hb6⟩ := hj'
    obtain ⟨a, ha, ha6⟩ := hd
    obtain rfl := addresses_unique hl i hi j (List.mem_of_find?_eq_some hj) a ha b hb
      (.inr ⟨dst, ha6, hb6⟩)
    exact ⟨ho, h⟩
  · simp at h

end Ownlab.Grants
