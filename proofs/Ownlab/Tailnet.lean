/-!
# What is known of the tailnet

`Tailnet::update` in `ownlab-daemon/src/tailscale/grants.rs`: what is kept of tailscaled's
status. Entries of the policy are only read again if they changed.
-/

namespace Ownlab.Tailnet

variable {Entry : Type}

structure Peer where
  /-- `Nas.tail1234.ts.net.`, or nothing. -/
  name : String
  /-- As text; the others are IPv4. -/
  ips : List (Bool × String)
  tags : List String
  deriving DecidableEq

structure Status where
  self : String
  peers : List Peer
  caps : List String
  deriving DecidableEq

structure Device where
  name : String
  tags : List String
  ip6 : String
  deriving DecidableEq

structure State (Entry : Type) where
  host : String
  devices : List Device
  outbound : List Entry
  caps : List String

def trimDots (s : List Char) : List Char := (s.reverse.dropWhile (· == '.')).reverse

def clean (s : String) : String := String.ofList ((trimDots s.toList).map Char.toLower)

def machine (s : String) : String := String.ofList (s.toList.takeWhile (· != '.'))

def device (p : Peer) : Option Device :=
  if clean p.name = "" then none else
  (p.ips.find? (·.1)).map fun ip => ⟨clean p.name, p.tags, ip.2⟩

def State.empty : State Entry := ⟨"", [], [], []⟩

/-- `read` is `entries`. -/
def State.update (read : List String → List Entry) (t : State Entry) (s : Status) : State Entry where
  host := machine (clean s.self)
  devices := s.peers.filterMap device
  outbound := if s.caps = t.caps then t.outbound else read s.caps
  caps := s.caps

def said (read : List String → List Entry) (s : Status) : State Entry :=
  ⟨machine (clean s.self), s.peers.filterMap device, read s.caps, s.caps⟩

theorem update_said (read : List String → List Entry) {t : State Entry} (s : Status)
    (h : t.outbound = read t.caps) : t.update read s = said read s := by
  have : (if s.caps = t.caps then t.outbound else read s.caps) = read s.caps := by
    split
    · rename_i e; rw [h, e]
    · rfl
  unfold State.update said
  rw [this]

/-- **What holds is what the last status says**, whatever was there before: an entry that is
gone from the policy, or a device that is gone, is gone here. -/
theorem update_last (read : List String → List Entry) (h : read [] = []) (before : List Status)
    (s : Status) : (before ++ [s]).foldl (State.update read) .empty = said read s := by
  have inv : ∀ (l : List Status) (t : State Entry), t.outbound = read t.caps →
      (l.foldl (State.update read) t).outbound = read (l.foldl (State.update read) t).caps := by
    intro l
    induction l with
    | nil => exact fun _ h => h
    | cons x l ih =>
      intro t ht
      rw [List.foldl_cons, update_said read x ht]
      exact ih _ rfl
  rw [List.foldl_append, List.foldl_cons, List.foldl_nil]
  exact update_said read s (inv before .empty h.symm)

/-- A device's address is its own, and it has a name. -/
theorem device_spec {p : Peer} {d : Device} (h : device p = some d) :
    (true, d.ip6) ∈ p.ips ∧ d.name = clean p.name ∧ d.name ≠ "" ∧ d.tags = p.tags := by
  unfold device at h
  split at h
  · cases h
  · rename_i hn
    obtain ⟨⟨a, b⟩, hf, rfl⟩ := Option.map_eq_some_iff.1 h
    have : a = true := by simpa using List.find?_some hf
    subst this
    exact ⟨List.mem_of_find?_eq_some hf, rfl, hn, rfl⟩

end Ownlab.Tailnet
