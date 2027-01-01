/-!
# Which port a UDP flow leaves from

`Ports` in `ownlab-net/src/egress.rs`. All flows of one source are to leave the host from the same
port, as from a router that NAT traversal works through. The relay counts them to know when
the port is free again.
-/

namespace Ownlab.Flows

structure State where
  /-- The flows there are: their source, and the port they leave from. -/
  flows : List (Nat × Nat)
  /-- The port of each source, and how many flows have it. -/
  ports : Nat → Option (Nat × Nat)

def State.empty : State := ⟨[], fun _ => none⟩

def set (f : Nat → Option (Nat × Nat)) (k : Nat) (v : Option (Nat × Nat)) :=
  fun x => if x = k then v else f x

/-- `Ports::wanted`. -/
def State.wanted (s : State) (src : Nat) : Option Nat := (s.ports src).map (·.1)

/-- `Ports::opened`: the host gave it `port`. -/
def State.opened (s : State) (src port : Nat) : State :=
  ⟨(src, port) :: s.flows, set s.ports src <| some <|
    match s.ports src with
    | some (p, n) => if p = port then (p, n + 1) else (port, 1)
    | none => (port, 1)⟩

/-- `Ports::closed`. -/
def State.closed (s : State) (src port : Nat) : State :=
  ⟨s.flows.erase (src, port), match s.ports src with
    | some (p, n) => if p = port then set s.ports src (if n = 1 then none else some (p, n - 1))
      else s.ports
    | none => s.ports⟩

inductive Step : State → State → Prop
  /-- The host gives the port that was asked for, or one that isn't in use. -/
  | opened {s : State} {src port : Nat} : s.wanted src = some port ∨ (src, port) ∉ s.flows →
      Step s (s.opened src port)
  | closed {s : State} {src port : Nat} : (src, port) ∈ s.flows → Step s (s.closed src port)

/-- The counts are right. -/
def Good (s : State) : Prop :=
  ∀ src p n, s.ports src = some (p, n) → 0 < n ∧ n = s.flows.count (src, p)

theorem empty_good : Good .empty := by intro _ _ _ h; cases h

/-- **The flows of each port are counted right**, so none is thought free that isn't. -/
theorem step_good {s t : State} (h : Step s t) (g : Good s) : Good t := by
  cases h with
  | @opened src port ha =>
    intro x p n hx
    simp only [State.opened, set] at hx ⊢
    split at hx
    · rename_i he; subst he
      injection hx with hx
      cases hp : s.ports x with
      | none =>
        rw [hp] at hx; simp only [Prod.mk.injEq] at hx
        obtain ⟨rfl, rfl⟩ := hx
        have : (x, port) ∉ s.flows := ha.resolve_left (by simp [State.wanted, hp])
        simp [List.count_eq_zero.2 this]
      | some e =>
        obtain ⟨q, m⟩ := e
        rw [hp] at hx
        simp only at hx
        split at hx
        · rename_i hq; subst hq
          simp only [Prod.mk.injEq] at hx
          obtain ⟨rfl, rfl⟩ := hx
          obtain ⟨_, hm⟩ := g _ _ _ hp
          simp [hm]
        · rename_i hq
          simp only [Prod.mk.injEq] at hx
          obtain ⟨rfl, rfl⟩ := hx
          have : (x, port) ∉ s.flows := ha.resolve_left (by simp [State.wanted, hp, hq])
          simp [List.count_eq_zero.2 this]
    · rename_i he
      obtain ⟨a, b⟩ := g _ _ _ hx
      refine ⟨a, b.trans ?_⟩
      rw [List.count_cons_of_ne]
      simp only [ne_eq, Prod.mk.injEq, not_and]; intro e; exact absurd e.symm he
  | @closed src port hm =>
    intro x p n hx
    simp only [State.closed] at hx ⊢
    have keep (hx : s.ports x = some (p, n)) (hne : (x, p) ≠ (src, port)) :
        0 < n ∧ n = (s.flows.erase (src, port)).count (x, p) := by
      obtain ⟨a, b⟩ := g _ _ _ hx
      exact ⟨a, by rw [List.count_erase_of_ne hne]; exact b⟩
    cases hp : s.ports src with
    | none =>
      rw [hp] at hx
      refine keep hx fun e => ?_
      simp only [Prod.mk.injEq] at e
      simp only at hx; rw [e.1, hp] at hx; cases hx
    | some e =>
      obtain ⟨q, m⟩ := e
      rw [hp] at hx
      simp only at hx
      split at hx
      · rename_i hq; subst hq
        simp only [set] at hx
        split at hx
        · rename_i he; subst he
          split at hx
          · cases hx
          · rename_i h1
            simp only [Option.some.injEq, Prod.mk.injEq] at hx
            obtain ⟨rfl, rfl⟩ := hx
            obtain ⟨a, b⟩ := g _ _ _ hp
            rw [List.count_erase_self]; omega
        · rename_i he
          exact keep hx fun e => he (Prod.mk.inj e).1
      · rename_i hq
        refine keep hx fun e => ?_
        simp only [Prod.mk.injEq] at e
        rw [e.1, hp] at hx
        simp only [Option.some.injEq, Prod.mk.injEq] at hx
        exact hq (hx.1.trans e.2)

/-- Every flow leaves from its source's port. -/
def Steady (s : State) : Prop := ∀ src p, (src, p) ∈ s.flows → s.wanted src = some p

/-- **All flows of a source leave from one port**, as long as the host gives it the port it has:
also when some of them end, and others are opened after. -/
theorem steady {s t : State} (h : Step s t) (g : Good s) (hs : Steady s)
    (given : ∀ src port q, t = s.opened src port → s.wanted src = some q → q = port) : Steady t := by
  cases h with
  | @opened src port _ =>
    intro x p hx
    have same : ∀ q, s.wanted src = some q → q = port := fun q => given src port q rfl
    have now : (s.opened src port).wanted src = some port := by
      cases hp : s.ports src with
      | none => simp [State.wanted, State.opened, set, hp]
      | some e => simp [State.wanted, State.opened, set, hp, same e.1 (by simp [State.wanted, hp])]
    rcases List.mem_cons.1 hx with hx' | hy
    · cases hx'; exact now
    · by_cases he : x = src
      · subst he
        have hp : p = port := same p (hs x p hy)
        rw [hp]; exact now
      · simpa [State.wanted, State.opened, set, he] using hs _ _ hy
  | @closed src port hm =>
    intro x p hx
    have hx : (x, p) ∈ s.flows.erase (src, port) := hx
    have hx' := List.mem_of_mem_erase hx
    have hw := hs _ _ hx'
    by_cases he : x = src
    · subst he
      have hw' := hs _ _ hm
      have : p = port := by rw [hw] at hw'; injection hw'
      subst this
      simp only [State.wanted, Option.map_eq_some_iff] at hw
      obtain ⟨⟨q, n⟩, hp, rfl⟩ := hw
      obtain ⟨_, hn⟩ := g _ _ _ hp
      have hc := List.count_pos_iff.2 hx
      rw [List.count_erase_self] at hc
      have : n ≠ 1 := by simp only at hn hc; omega
      simp [State.wanted, State.closed, hp, set, this]
    · simp only [State.wanted, State.closed] at hw ⊢
      cases s.ports src with
      | none => exact hw
      | some e =>
        simp only
        split
        · simpa [set, he] using hw
        · exact hw

end Ownlab.Flows
