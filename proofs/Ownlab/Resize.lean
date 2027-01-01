/-!
# CPUs and memory that change while instances run

`resize_workload` in `ownlab-daemon/src/instance.rs`, and `WorkloadRecord::update` in
`store.rs`: an instance is given its workload's new size live if its VM can take it, and
is replaced if not. Changes can follow each other faster than VMs are resized.
-/

namespace Ownlab.Resize

/-- vCPUs, and MiB of memory. -/
abbrev Size := Nat × Nat

structure Inst where
  id : Nat
  /-- The generation of its workload that it is of. -/
  gen : Nat
  /-- What its VM has, or will once it runs. -/
  size : Size
  /-- What its workload had when it was started. A snapshot's VM may have had less, or
  more. -/
  wanted : Size
  running : Bool
  /-- How far its VM can grow, if at all. -/
  room : Option Size
  deriving Repr

def Inst.fits (i : Inst) (s : Size) : Bool :=
  i.running && i.room.any fun r => decide (s.1 ≤ r.1 ∧ s.2 ≤ r.2)

/-- What a resize to `s` does if nothing else happens: the sizes after it, or nothing if the
instances are to be replaced. `refuses` are those whose VMM doesn't do it. -/
def outcome (insts : List Inst) (refuses : List Nat) (s : Size) : Option (List Size) :=
  if insts.all fun i => i.fits s && !refuses.contains i.id then some (insts.map fun _ => s)
  else none

/-- A workload, its instances that aren't to stop, and the resizes that were asked for. -/
structure World where
  spec : Size
  gen : Nat
  insts : List Inst
  /-- The next instance's. -/
  next : Nat
  /-- How many wait for their turn. -/
  waiting : Nat
  /-- The one whose turn it is: the size that it has read, and whom it is still to resize. -/
  active : Option (Size × List Nat)

def World.new (s : Size) : World := ⟨s, 1, [], 0, 0, none⟩

def resized (id : Nat) (s : Size) (i : Inst) : Inst := if i.id = id then { i with size := s } else i
def booted (id : Nat) (i : Inst) : Inst := if i.id = id then { i with running := true } else i

inductive Step : World → World → Prop
  /-- The size is changed, and nothing else that needs new instances. -/
  | change {w} (s : Size) : Step w { w with spec := s, waiting := w.waiting + 1 }
  /-- So is something else. -/
  | replace {w} (s : Size) : Step w { w with spec := s, gen := w.gen + 1 }
  /-- An instance is started, maybe from a snapshot, whose VM had another size. -/
  | start {w} (size : Size) (room : Option Size) :
      Step w { w with
        insts := ⟨w.next, w.gen, size, w.spec, false, room⟩ :: w.insts, next := w.next + 1 }
  /-- It runs. If it isn't of the size it should be, a resize is asked for. -/
  | boot {w} (id : Nat) :
      Step w { w with
        insts := w.insts.map (booted id)
        waiting := w.waiting +
          if w.insts.any fun i => i.id == id && i.size != i.wanted then 1 else 0 }
  /-- Instances end, or are asked to. -/
  | stop {w} (p : Inst → Bool) : Step w { w with insts := w.insts.filter p }
  | begin {w n} (ha : w.active = none) (hn : w.waiting = n + 1) :
      Step w { w with
        waiting := n
        active := some (w.spec, (w.insts.filter (·.gen = w.gen)).map (·.id)) }
  | resize {w s id todo} (ha : w.active = some (s, id :: todo))
      (hr : ∀ i ∈ w.insts, i.id = id → i.fits s = true) :
      Step w { w with insts := w.insts.map (resized id s), active := some (s, todo) }
  /-- One can't be resized: they are replaced, unless the size was changed again. -/
  | refuse {w s todo} (ha : w.active = some (s, todo)) :
      Step w { w with gen := if w.spec = s then w.gen + 1 else w.gen, active := none }
  | finish {w s} (ha : w.active = some (s, [])) : Step w { w with active := none }

inductive Reachable : World → Prop
  | new (s) : Reachable (World.new s)
  | step {w w'} : Reachable w → Step w w' → Reachable w'

def Settled (spec : Size) (i : Inst) : Prop :=
  if i.running then i.size = spec else i.wanted = spec

structure Good (w : World) : Prop where
  ids : ∀ i ∈ w.insts, i.id < w.next
  gens : ∀ i ∈ w.insts, i.gen ≤ w.gen
  todo : ∀ s l, w.active = some (s, l) → ∀ id ∈ l, id < w.next
  /-- Whoever isn't of the right size is about to be resized. -/
  core : w.waiting = 0 → ∀ i ∈ w.insts, i.gen = w.gen →
    Settled w.spec i ∨ ∃ s l, w.active = some (s, l) ∧ i.id ∈ l
  /-- And to the right one. -/
  act : w.waiting = 0 → ∀ s l, w.active = some (s, l) → ∀ i ∈ w.insts, i.id ∈ l →
    i.gen = w.gen → s = w.spec

theorem good_step {w w' : World} (h : Good w) (st : Step w w') : Good w' := by
  cases st with
  | change s => exact ⟨h.ids, h.gens, h.todo, by simp, by simp⟩
  | replace s =>
    refine ⟨h.ids, fun i hi => Nat.le_succ_of_le (h.gens i hi), h.todo, fun _ i hi hg => ?_,
      fun _ _ _ _ i hi _ hg => ?_⟩ <;>
    · have := h.gens i hi
      simp only at hg
      omega
  | start size room =>
    refine ⟨fun i hi => ?_, fun i hi => ?_, fun s l ha id hid => ?_, fun hw i hi hg => ?_,
      fun hw s l ha i hi hid hg => ?_⟩
    · rcases List.mem_cons.1 hi with rfl | hi
      · exact Nat.lt_succ_self _
      · exact Nat.lt_succ_of_lt (h.ids i hi)
    · rcases List.mem_cons.1 hi with rfl | hi
      · exact Nat.le_refl _
      · exact h.gens i hi
    · exact Nat.lt_succ_of_lt (h.todo s l ha id hid)
    · rcases List.mem_cons.1 hi with rfl | hi
      · exact .inl (by simp [Settled])
      · exact h.core hw i hi hg
    · rcases List.mem_cons.1 hi with rfl | hi
      · exact absurd (h.todo s l ha _ hid) (Nat.lt_irrefl _)
      · exact h.act hw s l ha i hi hid hg
  | boot id =>
    have same : ∀ i, (booted id i).id = i.id ∧ (booted id i).gen = i.gen := fun i => by
      unfold booted; split <;> simp
    refine ⟨fun j hj => ?_, fun j hj => ?_, h.todo, fun hw j hj hg => ?_,
      fun hw s l ha j hj hid hg => ?_⟩ <;>
      obtain ⟨i, hi, rfl⟩ := List.mem_map.1 hj
    · rw [(same i).1]; exact h.ids i hi
    · rw [(same i).2]; exact h.gens i hi
    · simp only [Nat.add_eq_zero_iff] at hw
      rw [(same i).2] at hg
      rw [(same i).1]
      refine (h.core hw.1 i hi hg).imp_left fun hs => ?_
      show Settled w.spec (booted id i)
      by_cases hid : i.id = id
      · have he : i.size = i.wanted := by
          have := hw.2
          simp only [ite_eq_right_iff, Nat.one_ne_zero, imp_false, Bool.not_eq_true,
            List.any_eq_false] at this
          have : (i.size != i.wanted) = false := by simpa [hid] using this i hi
          simpa using this
        cases hr : i.running <;> simp_all [Settled, booted]
      · simpa [booted, hid] using hs
    · simp only [Nat.add_eq_zero_iff] at hw
      rw [(same i).2] at hg
      rw [(same i).1] at hid
      exact h.act hw.1 s l ha i hi hid hg
  | stop p =>
    exact ⟨fun i hi => h.ids i (List.mem_filter.1 hi).1, fun i hi => h.gens i (List.mem_filter.1 hi).1,
      h.todo, fun hw i hi => h.core hw i (List.mem_filter.1 hi).1,
      fun hw s l ha i hi => h.act hw s l ha i (List.mem_filter.1 hi).1⟩
  | begin ha hn =>
    refine ⟨h.ids, h.gens, fun s l hl id hid => ?_, fun _ i hi hg => .inr ⟨_, _, rfl, ?_⟩,
      fun _ s l hl i _ _ _ => ?_⟩
    · simp only [Option.some.injEq, Prod.mk.injEq] at hl
      obtain ⟨_, rfl⟩ := hl
      obtain ⟨i, hi, rfl⟩ := List.mem_map.1 hid
      exact h.ids i (List.mem_filter.1 hi).1
    · exact List.mem_map_of_mem (List.mem_filter.2 ⟨hi, by simpa using hg⟩)
    · simp only [Option.some.injEq, Prod.mk.injEq] at hl
      exact hl.1.symm
  | @resize s id todo ha hr =>
    have same : ∀ i, (resized id s i).id = i.id ∧ (resized id s i).gen = i.gen := fun i => by
      unfold resized; split <;> simp
    refine ⟨fun j hj => ?_, fun j hj => ?_, fun s' l hl id' hid => ?_, fun hw j hj hg => ?_,
      fun hw s' l hl j hj hid hg => ?_⟩
    · obtain ⟨i, hi, rfl⟩ := List.mem_map.1 hj
      rw [(same i).1]; exact h.ids i hi
    · obtain ⟨i, hi, rfl⟩ := List.mem_map.1 hj
      rw [(same i).2]; exact h.gens i hi
    · simp only [Option.some.injEq, Prod.mk.injEq] at hl
      obtain ⟨rfl, rfl⟩ := hl
      exact h.todo _ _ ha id' (List.mem_cons_of_mem _ hid)
    · obtain ⟨i, hi, rfl⟩ := List.mem_map.1 hj
      rw [(same i).2] at hg
      rw [(same i).1]
      by_cases hid : i.id = id
      · have hs := h.act hw _ _ ha i hi (by simp [hid]) hg
        have hrun : i.running = true := by
          have := hr i hi hid
          simp only [Inst.fits, Bool.and_eq_true] at this
          exact this.1
        exact .inl (by simp [resized, hid, Settled, hrun, hs])
      · have he : resized id s i = i := by simp [resized, hid]
        rw [he]
        refine (h.core hw i hi hg).imp_right ?_
        rintro ⟨s', l, hl, hm⟩
        rw [ha] at hl
        simp only [Option.some.injEq, Prod.mk.injEq] at hl
        obtain ⟨rfl, rfl⟩ := hl
        exact ⟨_, _, rfl, (List.mem_cons.1 hm).resolve_left hid⟩
    · obtain ⟨i, hi, rfl⟩ := List.mem_map.1 hj
      rw [(same i).2] at hg
      rw [(same i).1] at hid
      simp only [Option.some.injEq, Prod.mk.injEq] at hl
      obtain ⟨rfl, rfl⟩ := hl
      exact h.act hw _ _ ha i hi (List.mem_cons_of_mem _ hid) hg
  | @refuse s todo ha =>
    refine ⟨h.ids, fun i hi => ?_, by simp, fun hw i hi hg => .inl ?_, by simp⟩
    · have := h.gens i hi
      simp only
      split <;> omega
    · simp only at hg
      split at hg
      · have := h.gens i hi
        omega
      · rename_i hne
        rcases h.core hw i hi hg with hs | ⟨s', l, hl, hm⟩
        · exact hs
        · rw [ha] at hl
          simp only [Option.some.injEq, Prod.mk.injEq] at hl
          obtain ⟨rfl, rfl⟩ := hl
          exact absurd (h.act hw _ _ ha i hi hm hg).symm hne
  | finish ha =>
    refine ⟨h.ids, h.gens, by simp, fun hw i hi hg => ?_, by simp⟩
    rcases h.core hw i hi hg with hs | ⟨s', l, hl, hm⟩
    · exact .inl hs
    · rw [ha] at hl
      simp only [Option.some.injEq, Prod.mk.injEq] at hl
      obtain ⟨_, rfl⟩ := hl
      cases hm

theorem reachable_good {w : World} (h : Reachable w) : Good w := by
  induction h with
  | new s => constructor <;> simp [World.new]
  | step _ st ih => exact good_step ih st

/-- **Once nothing is being resized, each running instance has the size that its workload is
to have**, however quickly changes followed each other, and whatever started from a snapshot
or ended meanwhile. Those of older generations are replaced (`Reconcile.gets_there`). -/
theorem settles {w : World} (h : Reachable w) (hw : w.waiting = 0) (ha : w.active = none)
    {i : Inst} (hi : i ∈ w.insts) (hg : i.gen = w.gen) (hr : i.running = true) :
    i.size = w.spec := by
  rcases (reachable_good h).core hw i hi hg with hs | ⟨_, _, hl, _⟩
  · simpa [Settled, hr] using hs
  · rw [ha] at hl; cases hl

/-- **Nobody is replaced if all can be resized.** -/
theorem live {insts : List Inst} {s : Size} (h : ∀ i ∈ insts, i.fits s = true) :
    outcome insts [] s = some (insts.map fun _ => s) := by
  have : (insts.all fun i => i.fits s && !([] : List Nat).contains i.id) = true := by
    simpa using h
  rw [outcome, ite_eq_left this]

end Ownlab.Resize
