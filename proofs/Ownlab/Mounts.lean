/-!
# Which VM has a volume

A volume is a file with an ext4 filesystem, which breaks if two VMs, or two disks of
one, write to it. The checks on mounts in `ownlab-api/src/manifest.rs`, and
`wait_for_volume` in `ownlab-daemon/src/instance.rs`.
-/

namespace Ownlab.Mounts

structure Mount where
  workload : String
  volume : String
  readOnly : Bool
  deriving DecidableEq, Repr

/-! ## What a project may have -/

/-- Whether `b` may be there with `a`. -/
def together (a b : Mount) : Bool :=
  a.volume != b.volume || (a.workload == b.workload && a.readOnly && b.readOnly)

/-- `Manifest::validate`, of all mounts of a project, given who has each volume so far
and whether only to read. -/
def check (users : String → Option (String × Bool)) : List Mount → Bool
  | [] => true
  | m :: rest =>
    match users m.volume with
    | none => check (fun v => if v = m.volume then some (m.workload, m.readOnly) else users v) rest
    | some (w, ro) => w == m.workload && ro && m.readOnly && check users rest

def valid (l : List Mount) : Bool := check (fun _ => none) l

theorem check_spec {users : String → Option (String × Bool)} {l : List Mount}
    (h : check users l = true) :
    l.Pairwise (fun a b => together a b = true) ∧
      ∀ m ∈ l, ∀ w ro, users m.volume = some (w, ro) →
        w = m.workload ∧ ro = true ∧ m.readOnly = true := by
  induction l generalizing users with
  | nil => simp
  | cons m rest ih =>
    unfold check at h
    split at h
    · rename_i hu
      obtain ⟨hp, hr⟩ := ih h
      refine ⟨List.pairwise_cons.2 ⟨fun b hb => ?_, hp⟩, fun a ha w ro hw => ?_⟩
      · by_cases hv : b.volume = m.volume
        · have := hr b hb m.workload m.readOnly (by simp [hv])
          simp [together, this.1, this.2.1, this.2.2]
        · simp [together, Ne.symm hv]
      · rcases List.mem_cons.1 ha with rfl | ha
        · rw [hu] at hw; cases hw
        · by_cases hv : a.volume = m.volume
          · rw [hv, hu] at hw; cases hw
          · exact hr a ha w ro (by simp [hv, hw])
    · rename_i w ro hu
      simp only [Bool.and_eq_true, beq_iff_eq] at h
      obtain ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩ := h
      obtain ⟨hp, hr⟩ := ih h4
      refine ⟨List.pairwise_cons.2 ⟨fun b hb => ?_, hp⟩, fun a ha w' ro' hw => ?_⟩
      · by_cases hv : b.volume = m.volume
        · have := hr b hb w ro (by rw [hv]; exact hu)
          simp [together, h3, this.2.2, ← this.1, h1]
        · simp [together, Ne.symm hv]
      · rcases List.mem_cons.1 ha with rfl | ha
        · rw [hu] at hw; cases hw; exact ⟨h1, h2, h3⟩
        · exact hr a ha w' ro' hw

/-- **A volume that is written to is mounted once**, in all of its project. One that is
only read may be mounted at several places, of one workload. -/
theorem written_once {l : List Mount} (h : valid l = true) :
    l.Pairwise fun a b => a.volume = b.volume →
      a.workload = b.workload ∧ a.readOnly = true ∧ b.readOnly = true := by
  refine (check_spec h).1.imp fun {a b} hab hv => ?_
  simpa [together, hv, and_assoc] using hab

/-! ## Which instance has it

Mounts change, and instances of the workload that had the volume may still be
stopping. -/

structure Inst where
  volumes : List String
  /-- It hasn't finished: its VM may run. -/
  live : Bool
  stopping : Bool
  deriving Repr

structure World where
  insts : String → Option Inst
  /-- Who has been given which volume, and not finished since. -/
  held : List (String × String)

/-- Whether another instance than `me` may have the volume. -/
def Taken (w : World) (me v : String) : Prop :=
  ∃ n i, n ≠ me ∧ w.insts n = some i ∧ i.live = true ∧ v ∈ i.volumes

inductive Step : World → World → Prop
  /-- `new_instance`: its volumes are known before it asks for any. -/
  | start (w : World) (n : String) (vs : List String) (h : ∀ i, w.insts n = some i → i.live = false) :
      Step w { w with insts := fun m => if m = n then some ⟨vs, true, false⟩ else w.insts m }
  /-- `attach_volumes`, once `wait_for_volume` lets it. -/
  | attach (w : World) (n v : String) (i : Inst) (hi : w.insts n = some i) (hl : i.live = true)
      (hv : v ∈ i.volumes) (h : ¬ Taken w n v) : Step w { w with held := (n, v) :: w.held }
  | stop (w : World) (n : String) (i : Inst) (hi : w.insts n = some i) :
      Step w { w with insts := fun m => if m = n then some { i with stopping := true } else w.insts m }
  /-- Its VM is gone by then. -/
  | finish (w : World) (n : String) (i : Inst) (hi : w.insts n = some i) :
      Step w { insts := fun m => if m = n then some { i with live := false } else w.insts m
               held := w.held.filter (·.1 ≠ n) }

inductive Reachable : World → Prop
  | empty : Reachable ⟨fun _ => none, []⟩
  | step {w w' : World} : Reachable w → Step w w' → Reachable w'

structure Good (w : World) : Prop where
  known : ∀ n v, (n, v) ∈ w.held → ∃ i, w.insts n = some i ∧ i.live = true ∧ v ∈ i.volumes
  one : ∀ n m v, (n, v) ∈ w.held → (m, v) ∈ w.held → n = m

theorem step_good {w w' : World} (h : Good w) (s : Step w w') : Good w' := by
  cases s with
  | start n vs hn =>
    refine ⟨fun m v hm => ?_, h.one⟩
    obtain ⟨i, hi, hl, hv⟩ := h.known m v hm
    have : m ≠ n := fun e => by have := hn i (e ▸ hi); simp [hl] at this
    exact ⟨i, by simp [this, hi], hl, hv⟩
  | attach n v i hi hl hv ht =>
    have alone : ∀ m, (m, v) ∈ w.held → m = n := fun m hm => by
      obtain ⟨j, hj, hjl, hjv⟩ := h.known m v hm
      exact Classical.byContradiction fun e => ht ⟨m, j, e, hj, hjl, hjv⟩
    refine ⟨fun m u hm => ?_, fun a b u ha hb => ?_⟩
    · rcases List.mem_cons.1 hm with e | hm
      · cases e; exact ⟨i, hi, hl, hv⟩
      · exact h.known m u hm
    · rcases List.mem_cons.1 ha with e | ha <;> rcases List.mem_cons.1 hb with e' | hb
      · cases e; cases e'; rfl
      · cases e; exact (alone b hb).symm
      · cases e'; exact alone a ha
      · exact h.one a b u ha hb
  | stop n i hi =>
    refine ⟨fun m v hm => ?_, h.one⟩
    obtain ⟨j, hj, hl, hv⟩ := h.known m v hm
    by_cases e : m = n
    · subst e; rw [hi] at hj; cases hj
      exact ⟨{ i with stopping := true }, by simp, hl, hv⟩
    · exact ⟨j, by simp [e, hj], hl, hv⟩
  | finish n i hi =>
    refine ⟨fun m v hm => ?_, fun a b v ha hb =>
      h.one a b v (List.mem_filter.1 ha).1 (List.mem_filter.1 hb).1⟩
    obtain ⟨hm, hne⟩ := List.mem_filter.1 hm
    obtain ⟨j, hj, hl, hv⟩ := h.known m v hm
    have : m ≠ n := by simpa using hne
    exact ⟨j, by simp [this, hj], hl, hv⟩

/-- **No two instances ever have a volume at once**, whichever workloads they are of,
and however mounts were changed. -/
theorem one_instance {w : World} (h : Reachable w) {n m v : String} (hn : (n, v) ∈ w.held)
    (hm : (m, v) ∈ w.held) : n = m := by
  have : Good w := by
    clear hn hm
    induction h with
    | empty => exact ⟨by simp, by simp⟩
    | step _ s ih => exact step_good ih s
  exact this.one n m v hn hm

/-- `wait_for_volume`: to go on, to wait for one that is stopping, or to give up. -/
inductive Answer
  | free | wait | taken
  deriving DecidableEq, Repr

def ask (others : List Inst) (v : String) : Answer :=
  let holders := others.filter fun i => i.live && i.volumes.contains v
  if holders.isEmpty then .free else if holders.all (·.stopping) then .wait else .taken

/-- It goes on only if nobody else may have it. -/
theorem ask_free {w : World} {me v : String} {others : List (String × Inst)}
    (hc : ∀ n i, n ≠ me → w.insts n = some i → (n, i) ∈ others)
    (h : ask (others.map (·.2)) v = .free) : ¬ Taken w me v := by
  rintro ⟨n, i, hn, hi, hl, hv⟩
  unfold ask at h
  simp only at h
  split at h
  · rename_i he
    have : i ∈ (others.map (·.2)).filter fun i => i.live && i.volumes.contains v :=
      List.mem_filter.2 ⟨List.mem_map.2 ⟨_, hc n i hn hi, rfl⟩, by simp [hl, hv]⟩
    rw [List.isEmpty_iff.1 he] at this
    cases this
  · split at h <;> cases h

end Ownlab.Mounts
