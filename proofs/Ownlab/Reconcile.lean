import Ownlab.Small

/-!
# Which instances run (`ownlab-daemon/src/reconcile.rs` and `sched.rs`)

A pass compares what a workload is to have with its instances. An instance that is
told to stop does so in its own time, and any may finish at any moment. Times are in
seconds.
-/

namespace Ownlab.Reconcile

inductive Restart
  | always | onFailure | never
  deriving DecidableEq, Repr

structure Workload where
  gen : Nat
  replicas : Nat
  stopped : Bool
  /-- It has a schedule. -/
  job : Bool
  restart : Restart
  /-- `Completed`: the generation, and the slots, or all. -/
  completed : Option (Nat × Option (List Nat))

structure Inst where
  name : String
  /-- None for one from when it wasn't known. -/
  slot : Option Nat
  gen : Nat
  live : Bool
  stopRequested : Bool
  timedOut : Bool
  /-- It exited with 0. -/
  ok : Bool
  restarts : Nat
  finishedAt : Nat
  deriving DecidableEq, Repr

inductive Action
  | keep | stop (i : Inst) | start (restarts : Nat) | complete (i : Inst)
  deriving DecidableEq, Repr

def Workload.done (w : Workload) (s : Nat) : Bool :=
  w.completed.any fun (g, slots) => g == w.gen && slots.all (·.contains s)

def Workload.desired (w : Workload) : Nat := if w.stopped || w.job then 0 else w.replicas

def Restart.again : Restart → Bool → Bool
  | .always, _ => true
  | .onFailure, ok => !ok
  | .never, _ => false

/-- `max_by_key` with the time it finished: the last of the latest. -/
def latest : List Inst → Option Inst
  | [] => none
  | i :: l => match latest l with
    | none => some i
    | some j => if i.finishedAt ≤ j.finishedAt then some j else some i

def within (s : Nat) (l : List Inst) : List Inst := l.filter (·.slot == some s)

/-- `slot_action`. -/
def slotAction (w : Workload) (s : Nat) (l : List Inst) (now : Nat) : Action :=
  match (within s l).find? (·.live) with
  | some i => if i.gen = w.gen then .keep else .stop i
  | none => match latest (within s l) with
    | none => if w.done s then .keep else .start 0
    | some last =>
      if last.gen ≠ w.gen ∨ (last.stopRequested ∧ ¬last.timedOut) then .start 0
      else if w.restart.again last.ok then
        if last.finishedAt + backoff last.restarts ≤ now then .start (last.restarts + 1) else .keep
      else if w.done s then .keep else .complete last

def beyond (w : Workload) (i : Inst) : Bool := i.slot.all fun s => decide (w.desired ≤ s)

/-- `excess`: which to stop, and which to forget. -/
def excess (w : Workload) (l : List Inst) : List Inst × List Inst :=
  ((l.filter (beyond w)).filter (·.live),
    if w.stopped then [] else (l.filter (beyond w)).filter fun i => !i.live)

def starts (w : Workload) (s : Nat) (l : List Inst) (now : Nat) : Bool :=
  match slotAction w s l now with
  | .start _ => true
  | _ => false

/-- Whether a pass asks an instance to stop. -/
def stops (w : Workload) (l : List Inst) (now : Nat) (i : Inst) : Bool :=
  (excess w l).1.contains i ||
    (List.range w.desired).any fun s => slotAction w s l now = .stop i

/-- What a pass leaves: `once`, if every instance that it is to start can be. -/
def pass (w : Workload) (l : List Inst) (now : Nat) (fresh : Nat → String) : List Inst :=
  ((l.filter fun i => !(excess w l).2.contains i &&
      !(i.slot.any fun s => decide (s < w.desired) && starts w s l now)).map
    fun i => { i with stopRequested := i.stopRequested || stops w l now i }) ++
  (List.range w.desired).filterMap fun s => match slotAction w s l now with
    | .start r => some ⟨fresh s, some s, w.gen, true, false, false, false, r, 0⟩
    | _ => none

/-! ## One at a time -/

theorem latest_mem {l : List Inst} {i : Inst} (h : latest l = some i) : i ∈ l := by
  induction l generalizing i with
  | nil => simp [latest] at h
  | cons a l ih =>
    simp only [latest] at h
    split at h
    · simp_all
    · split at h
      · rename_i j hj _; cases h; exact List.mem_cons_of_mem _ (ih hj)
      · simp_all

theorem mem_within {s : Nat} {l : List Inst} {i : Inst} :
    i ∈ within s l ↔ i ∈ l ∧ i.slot = some s := by simp [within, List.mem_filter]

/-- **An instance is only started where none is left running.** -/
theorem start_free {w : Workload} {s : Nat} {l : List Inst} {now r : Nat}
    (h : slotAction w s l now = .start r) : ∀ i ∈ l, i.slot = some s → i.live = false := by
  unfold slotAction at h
  split at h
  · split at h <;> cases h
  · rename_i hn
    intro i hi hs
    have := List.find?_eq_none.1 hn i (mem_within.2 ⟨hi, hs⟩)
    simpa using this

/-- How many run in a slot. -/
def running (s : Nat) (l : List Inst) : Nat := ((within s l).filter (·.live)).length

theorem running_zero {s : Nat} {l : List Inst} :
    running s l = 0 ↔ ∀ i ∈ l, i.slot = some s → i.live = false := by
  simp [running, List.filter_eq_nil_iff, mem_within]

theorem running_append (s : Nat) (a b : List Inst) :
    running s (a ++ b) = running s a + running s b := by simp [running, within]

theorem running_map_le (s : Nat) (l : List Inst) (p : Inst → Bool) (f : Inst → Bool) :
    running s ((l.filter p).map fun i => { i with stopRequested := f i }) ≤ running s l := by
  induction l with
  | nil => simp
  | cons a l ih =>
    have hc : ∀ (a : Inst) (l : List Inst), running s (a :: l) =
        (if a.slot = some s ∧ a.live = true then 1 else 0) + running s l := by
      intro a l
      simp only [running, within, List.filter_cons]
      by_cases h : a.slot = some s <;> cases h' : a.live <;> simp [h, h'] <;> omega
    rw [hc]
    by_cases hp : p a = true
    · simp only [List.filter_cons, hp, ↓reduceIte, List.map_cons, hc]; omega
    · simp only [List.filter_cons, hp, Bool.false_eq_true, ↓reduceIte]; omega

/-- What a pass starts in one slot. -/
def started (w : Workload) (l : List Inst) (now : Nat) (fresh : Nat → String) (s : Nat) :
    Option Inst :=
  match slotAction w s l now with
  | .start r => some ⟨fresh s, some s, w.gen, true, false, false, false, r, 0⟩
  | _ => none

theorem pass_eq (w : Workload) (l : List Inst) (now : Nat) (fresh : Nat → String) :
    pass w l now fresh = ((l.filter fun i => !(excess w l).2.contains i &&
      !(i.slot.any fun s => decide (s < w.desired) && starts w s l now)).map
    fun i => { i with stopRequested := i.stopRequested || stops w l now i }) ++
      (List.range w.desired).filterMap (started w l now fresh) := rfl

theorem started_slot {w : Workload} {l : List Inst} {now : Nat} {fresh : Nat → String} {s : Nat}
    {i : Inst} (h : started w l now fresh s = some i) : i.slot = some s ∧ i.live = true ∧
      i.gen = w.gen ∧ i.stopRequested = false ∧ ∃ r, slotAction w s l now = .start r := by
  unfold started at h
  split at h
  · rename_i r hr; cases h; exact ⟨rfl, rfl, rfl, rfl, r, hr⟩
  · cases h

theorem running_started {w : Workload} {l : List Inst} {now : Nat} {fresh : Nat → String} {s : Nat}
    {ns : List Nat} (hn : ns.Nodup) : running s (ns.filterMap (started w l now fresh)) ≤ 1 ∧
      (running s (ns.filterMap (started w l now fresh)) ≠ 0 →
        s ∈ ns ∧ ∃ r, slotAction w s l now = .start r) := by
  have hz : ∀ ns : List Nat, s ∉ ns → running s (ns.filterMap (started w l now fresh)) = 0 := by
    intro ns hs
    rw [running_zero]
    intro i hi hslot
    obtain ⟨t, ht, h⟩ := List.mem_filterMap.1 hi
    have := (started_slot h).1.symm.trans hslot
    cases this; exact absurd ht hs
  induction ns with
  | nil => simp [running, within]
  | cons a ns ih =>
    have ⟨ha, hn⟩ := List.nodup_cons.1 hn
    by_cases has : a = s
    · subst has
      have h0 := hz ns ha
      cases hst : started w l now fresh a with
      | none => simp [hst, h0]
      | some i =>
        obtain ⟨h1, h2, _, _, h5⟩ := started_slot hst
        have : running a [i] = 1 := by simp [running, within, h1, h2]
        have e : (a :: ns).filterMap (started w l now fresh) =
            [i] ++ ns.filterMap (started w l now fresh) := by simp [hst]
        rw [e, running_append, this, h0]
        exact ⟨by omega, fun _ => ⟨by simp, h5⟩⟩
    · obtain ⟨b, c⟩ := ih hn
      cases hst : started w l now fresh a with
      | none =>
        rw [List.filterMap_cons, hst]
        exact ⟨b, fun h => ⟨List.mem_cons_of_mem _ (c h).1, (c h).2⟩⟩
      | some i =>
        have h1 := (started_slot hst).1
        have : running s [i] = 0 := by simp [running, within, h1, has]
        have e : (a :: ns).filterMap (started w l now fresh) =
            [i] ++ ns.filterMap (started w l now fresh) := by simp [hst]
        rw [e, running_append, this, Nat.zero_add]
        exact ⟨b, fun h => ⟨List.mem_cons_of_mem _ (c h).1, (c h).2⟩⟩

/-- **No two instances of one replica run at once**, whatever was changed meanwhile. The
workload's volumes and addresses are then never used twice. -/
theorem one_at_a_time {w : Workload} {l : List Inst} (h : ∀ s, running s l ≤ 1) (now : Nat)
    (fresh : Nat → String) : ∀ s, running s (pass w l now fresh) ≤ 1 := by
  intro s
  rw [pass_eq, running_append]
  have a := running_map_le s l (fun i => !(excess w l).2.contains i &&
      !(i.slot.any fun s => decide (s < w.desired) && starts w s l now))
    (fun i => i.stopRequested || stops w l now i)
  have ⟨b, c⟩ := @running_started w l now fresh s (List.range w.desired) List.nodup_range
  have hs := h s
  by_cases hz : running s ((List.range w.desired).filterMap (started w l now fresh)) = 0
  · omega
  · obtain ⟨_, r, hr⟩ := c hz
    have : running s l = 0 := running_zero.2 (start_free hr)
    omega

/-- Instances that finish don't change that. -/
theorem finishing {l : List Inst} (h : ∀ s, running s l ≤ 1) (p : Inst → Bool) (t : Nat) :
    ∀ s, running s (l.map fun i => if p i then { i with live := false, finishedAt := t } else i) ≤ 1 := by
  intro s
  refine Nat.le_trans ?_ (h s)
  clear h
  induction l with
  | nil => simp
  | cons a l ih =>
    have hc : ∀ (a : Inst) (l : List Inst), running s (a :: l) =
        (if a.slot = some s ∧ a.live = true then 1 else 0) + running s l := by
      intro a l
      simp only [running, within, List.filter_cons]
      by_cases h : a.slot = some s <;> cases h' : a.live <;> simp [h, h'] <;> omega
    rw [List.map_cons, hc, hc]
    by_cases hp : p a = true
    · simp only [hp, ↓reduceIte, Bool.false_eq_true, and_false]; omega
    · simp only [hp, Bool.false_eq_true, ↓reduceIte]; omega

/-! ## It gets there -/

/-- Those that were asked to stop have. -/
def stopped (l : List Inst) (t : Nat) : List Inst :=
  l.map fun i => if i.live && i.stopRequested then { i with live := false, finishedAt := t } else i

/-- An instance that is to be. -/
def Wanted (w : Workload) (i : Inst) : Prop :=
  i.gen = w.gen ∧ i.stopRequested = false ∧ ∃ s, i.slot = some s ∧ s < w.desired

theorem stop_live {w : Workload} {s : Nat} {l : List Inst} {now : Nat} {i : Inst}
    (h : slotAction w s l now = .stop i) :
    i ∈ l ∧ i.slot = some s ∧ i.live = true ∧ i.gen ≠ w.gen := by
  unfold slotAction at h
  split at h
  · rename_i j hj
    split at h
    · cases h
    · rename_i hg; cases h
      have hm := mem_within.1 (List.mem_of_find?_eq_some hj)
      exact ⟨hm.1, hm.2, by simpa using List.find?_some hj, hg⟩
  · split at h
    · split at h <;> cases h
    · split at h
      · cases h
      · split at h <;> split at h <;> cases h

theorem same_of_running {s : Nat} {l : List Inst} (h : running s l ≤ 1) {i j : Inst}
    (hi : i ∈ l) (hj : j ∈ l) (si : i.slot = some s) (sj : j.slot = some s) (li : i.live = true)
    (lj : j.live = true) : i = j := by
  have a : i ∈ (within s l).filter (·.live) := List.mem_filter.2 ⟨mem_within.2 ⟨hi, si⟩, li⟩
  have b : j ∈ (within s l).filter (·.live) := List.mem_filter.2 ⟨mem_within.2 ⟨hj, sj⟩, lj⟩
  unfold running at h
  match e : (within s l).filter (·.live), h with
  | [], _ => rw [e] at a; cases a
  | [k], _ => rw [e] at a b; simp at a b; rw [a, b]
  | _ :: _ :: _, h => rw [e] at h; simp at h

/-- Once those that a pass asked to have stopped, only what is wanted is left. -/
theorem wanted_after {w : Workload} {l : List Inst} (h : ∀ s, running s l ≤ 1) (now t : Nat)
    (fresh : Nat → String) :
    ∀ i ∈ stopped (pass w l now fresh) t, i.live = true → Wanted w i := by
  intro i hi hl
  obtain ⟨j, hj, e⟩ := List.mem_map.1 hi
  have hj' : j.live = true ∧ j.stopRequested = false ∧ j = i := by
    split at e
    · subst e; simp at hl
    · rename_i hn; subst e; refine ⟨hl, ?_, rfl⟩; simpa [hl] using hn
  obtain ⟨_, hsr, rfl⟩ := hj'
  rw [pass_eq] at hj
  rcases List.mem_append.1 hj with hj | hj
  · obtain ⟨k, hk, rfl⟩ := List.mem_map.1 hj
    have hkl := (List.mem_filter.1 hk).1
    simp only [Bool.or_eq_false_iff] at hsr hl
    obtain ⟨hsr, hst⟩ := hsr
    simp only [stops, Bool.or_eq_false_iff] at hst
    have hb : beyond w k = false := by
      cases hb : beyond w k with
      | false => rfl
      | true =>
        have := hst.1
        simp [excess, hkl, hl, hb] at this
    simp only [beyond] at hb
    cases hs : k.slot with
    | none => simp [hs] at hb
    | some s =>
      simp only [hs, Option.all_some, decide_eq_false_iff_not, Nat.not_le] at hb
      have hsr' : (k.stopRequested || stops w l now k) = false := by
        unfold stops; rw [hsr, hst.1, hst.2]; rfl
      refine ⟨?_, hsr', s, rfl, hb⟩
      apply Classical.byContradiction
      intro hg
      have := List.any_eq_false.1 hst.2 s (List.mem_range.2 hb)
      apply this
      simp only [decide_eq_true_eq]
      unfold slotAction
      have hkw : k ∈ within s l := mem_within.2 ⟨hkl, hs⟩
      split
      · rename_i m hm
        have hmw := mem_within.1 (List.mem_of_find?_eq_some hm)
        have : m = k := same_of_running (h s) hmw.1 hkl hmw.2 hs
          (by simpa using List.find?_some hm) hl
        subst this
        exact ite_eq_right hg
      · rename_i hn
        have := List.find?_eq_none.1 hn k hkw
        simp [hl] at this
  · obtain ⟨s, hs, h⟩ := List.mem_filterMap.1 hj
    obtain ⟨a, _, c, d, _⟩ := started_slot h
    exact ⟨c, d, s, a, List.mem_range.1 hs⟩

/-- Why a replica isn't running: it has done its work, or failed just now. -/
def Resting (w : Workload) (s : Nat) (l : List Inst) (now : Nat) : Prop :=
  w.done s = true ∨ ∃ last ∈ l, last.slot = some s ∧ last.gen = w.gen ∧
    ¬(last.stopRequested = true ∧ last.timedOut = false) ∧
    (w.restart.again last.ok = false ∨ now < last.finishedAt + backoff last.restarts)

/-- **What is wanted runs, and nothing else.** However many changes were made before: once
the instances that a pass asked to stop have done so, the next pass leaves only
instances of the workload as it is now, and one for each replica that doesn't rest. -/
theorem gets_there {w : Workload} {l : List Inst} (h : ∀ s, running s l ≤ 1) (now t now' : Nat)
    (fresh fresh' : Nat → String) :
    let l' := stopped (pass w l now fresh) t
    let l'' := pass w l' now' fresh'
    (∀ i ∈ l'', i.live = true → Wanted w i) ∧
      ∀ s < w.desired, running s l'' = 1 ∨ Resting w s l' now' := by
  intro l' l''
  have hw : ∀ i ∈ l', i.live = true → Wanted w i := wanted_after h now t fresh
  have h1 : ∀ s, running s l' ≤ 1 := by
    exact finishing (l := pass w l now fresh) (one_at_a_time h now fresh)
      (fun i => i.live && i.stopRequested) t
  have hstop : ∀ i ∈ l', i.live = true → stops w l' now' i = false := by
    intro i hi hl
    obtain ⟨hg, _, s, hs, hd⟩ := hw i hi hl
    simp only [stops, Bool.or_eq_false_iff]
    refine ⟨?_, ?_⟩
    · simp [excess, beyond, hs, hd]
    · refine List.any_eq_false.2 fun s' _ => ?_
      simp only [decide_eq_true_eq]
      intro e
      exact (stop_live e).2.2.2 hg
  have hkeep : ∀ i ∈ l', i.live = true → i ∈ l'' := by
    intro i hi hl
    obtain ⟨hg, hsr, s, hs, hd⟩ := hw i hi hl
    show i ∈ pass w l' now' fresh'
    rw [pass_eq]
    refine List.mem_append_left _ (List.mem_map.2 ⟨i, List.mem_filter.2 ⟨hi, ?_⟩, ?_⟩)
    · simp only [Bool.and_eq_true, Bool.not_eq_true', hs, Option.any_some]
      refine ⟨?_, ?_⟩
      · cases hst : w.stopped <;> simp [excess, hst, hl]
      · cases hst : starts w s l' now' with
        | false => simp
        | true =>
          unfold starts at hst
          split at hst
          · rename_i r hr
            have := start_free hr i hi hs
            rw [hl] at this; cases this
          · cases hst
    · rw [hsr, hstop i hi hl]; cases i; simp_all
  refine ⟨?_, ?_⟩
  · intro i hi hl
    have hi : i ∈ pass w l' now' fresh' := hi
    rw [pass_eq] at hi
    rcases List.mem_append.1 hi with hi | hi
    · obtain ⟨k, hk, rfl⟩ := List.mem_map.1 hi
      have hkl := (List.mem_filter.1 hk).1
      obtain ⟨a, b, c⟩ := hw k hkl hl
      exact ⟨a, by simp [b, hstop k hkl hl], c⟩
    · obtain ⟨s, hs, h⟩ := List.mem_filterMap.1 hi
      obtain ⟨a, _, c, d, _⟩ := started_slot h
      exact ⟨c, d, s, a, List.mem_range.1 hs⟩
  · intro s hs
    have hle : running s (pass w l' now' fresh') ≤ 1 := one_at_a_time h1 now' fresh' s
    have hone : ∀ i ∈ l'', i.slot = some s → i.live = true → running s l'' = 1 := by
      intro i hi hsl hl
      have : running s l'' ≠ 0 := fun h0 => by
        have := running_zero.1 h0 i hi hsl; rw [hl] at this; cases this
      have : running s l'' ≤ 1 := hle
      omega
    by_cases hr : ∃ i ∈ l', i.slot = some s ∧ i.live = true
    · obtain ⟨i, hi, hsl, hl⟩ := hr
      exact .inl (hone i (hkeep i hi hl) hsl hl)
    · cases ha : slotAction w s l' now' with
      | start r =>
        left
        refine hone ⟨fresh' s, some s, w.gen, true, false, false, false, r, 0⟩ ?_ rfl rfl
        show _ ∈ pass w l' now' fresh'
        rw [pass_eq]
        refine List.mem_append_right _ (List.mem_filterMap.2 ⟨s, List.mem_range.2 hs, ?_⟩)
        simp [started, ha]
      | stop i =>
        have := stop_live ha
        exact absurd ⟨i, this.1, this.2.1, this.2.2.1⟩ hr
      | keep | complete =>
        right
        unfold slotAction at ha
        split at ha
        · rename_i i hi
          have hm := mem_within.1 (List.mem_of_find?_eq_some hi)
          exact absurd ⟨i, hm.1, hm.2, by simpa using List.find?_some hi⟩ hr
        · split at ha
          · split at ha
            · rename_i hd; exact .inl hd
            · cases ha
          · rename_i last hlast
            have hm := mem_within.1 (latest_mem hlast)
            split at ha
            · cases ha
            · rename_i hg
              simp only [not_or, ne_eq, Decidable.not_not] at hg
              refine .inr ⟨last, hm.1, hm.2, hg.1, ?_, ?_⟩
              · intro ⟨a, b⟩; exact hg.2 ⟨a, by simp [b]⟩
              · split at ha
                · split at ha
                  · cases ha
                  · right; omega
                · left; rename_i hn; simpa using hn

/-- **Of a stopped workload nothing is left running**, nor of one that is a job now, but
for its runs. -/
theorem none_left {w : Workload} {l : List Inst} (h : ∀ s, running s l ≤ 1)
    (hw : w.stopped = true ∨ w.job = true) (now t : Nat) (fresh : Nat → String) :
    ∀ i ∈ stopped (pass w l now fresh) t, i.live = false := by
  intro i hi
  cases hl : i.live with
  | false => rfl
  | true =>
    obtain ⟨_, _, s, _, hs⟩ := wanted_after h now t fresh i hi hl
    have : w.desired = 0 := by rcases hw with e | e <;> simp [Workload.desired, e]
    omega

/-! ## Once is enough -/

/-- `Store::mark_completed`. -/
def Workload.mark (w : Workload) (s : Nat) : Workload :=
  { w with completed := some (w.gen, match w.completed with
      | some (g, slots) => if g = w.gen then slots.map (s :: ·) else some [s]
      | none => some [s]) }

/-- **That one replica is done says nothing about the others.** -/
theorem mark_done (w : Workload) (s s' : Nat) :
    (w.mark s).done s' = (w.done s' || s' == s) := by
  unfold Workload.mark Workload.done
  cases h : w.completed with
  | none => by_cases e : s' = s <;> simp [e]
  | some c =>
    obtain ⟨g, slots⟩ := c
    by_cases hg : g = w.gen
    · subst hg; cases slots with
      | none => simp
      | some l => simp only [↓reduceIte, Option.map_some, Option.any_some, BEq.rfl, Bool.true_and,
          Option.all_some, List.contains_cons, Bool.or_comm]
    · have : (g == w.gen) = false := by simp [hg]
      by_cases e : s' = s <;> simp [hg, this, e]

/-- **What ran to completion doesn't run again**: not while the daemon knows of the
instance, and not when it has restarted, or forgot it. -/
theorem done_once {w : Workload} {s : Nat} {l : List Inst} {now : Nat} (hd : w.done s = true)
    (hr : ∀ i ∈ l, i.slot = some s → i.live = false → i.gen = w.gen ∧ i.stopRequested = false ∧
      w.restart.again i.ok = false) (r : Nat) : slotAction w s l now ≠ .start r := by
  intro h
  have hf := start_free h
  unfold slotAction at h
  split at h
  · split at h <;> cases h
  · split at h
    · simp [hd] at h
    · rename_i last hlast
      have hm := mem_within.1 (latest_mem hlast)
      obtain ⟨a, b, c⟩ := hr last hm.1 hm.2 (hf last hm.1 hm.2)
      simp [a, b, c, hd] at h

/-- **After the daemon has restarted, every replica that wasn't done runs again.** -/
theorem comes_back {w : Workload} {s : Nat} (h : w.done s = false) (now : Nat) :
    slotAction w s [] now = .start 0 := by simp [slotAction, within, latest, h]

/-- What fails is started again, later every time, up to a minute. -/
theorem backs_off {w : Workload} {s : Nat} {l : List Inst} {now r : Nat}
    (h : slotAction w s l now = .start (r + 1)) : ∃ last ∈ l, last.slot = some s ∧
      last.restarts = r ∧ w.restart.again last.ok = true ∧
      last.finishedAt + backoff r ≤ now := by
  unfold slotAction at h
  split at h
  · split at h <;> cases h
  · split at h
    · split at h <;> cases h
    · rename_i last hlast
      have hm := mem_within.1 (latest_mem hlast)
      split at h
      · cases h
      · split at h
        · split at h
          · rename_i ha hb
            cases h
            exact ⟨last, hm.1, hm.2, rfl, ha, hb⟩
          · cases h
        · split at h <;> cases h

/-! ## Jobs -/

/-- `JobState`: when it was last looked at, and when it is to run (`none`: never). -/
structure Job where
  since : Nat
  next : Option Nat
  deriving DecidableEq, Repr

/-- `due_at`. -/
def dueAt : Option Job → Nat → Option Bool
  | some j, now =>
    if j.next.any (· ≤ now) then some true
    else if j.since - 60 ≤ now then none else some false
  | none, _ => some false

/-- What `tick` does: whether the job runs, and what is remembered. `next` is
`next_after` for its schedule. -/
def tick (next : Nat → Option Nat) (j : Option Job) (now : Nat) : Bool × Option Job :=
  match dueAt j now with
  | none => (false, j)
  | some run => (run, some ⟨now, next now⟩)

/-- `next_after` gives the first time after another that is on the schedule. -/
def Follows (on : Nat → Prop) (next : Nat → Option Nat) : Prop :=
  ∀ t, (∀ o, next t = some o → on o ∧ t < o) ∧ ∀ o, on o → t < o → ∃ n, next t = some n ∧ n ≤ o

/-- It is remembered when it is to run after `t`. -/
def Job.Good (on : Nat → Prop) (j : Job) (t : Nat) : Prop :=
  (∀ o, j.next = some o → on o ∧ t < o) ∧ ∀ o, on o → t < o → ∃ n, j.next = some n ∧ n ≤ o

/-- **A job runs when its schedule says**: from one look to the next, if and only if it
was to run in between, however often or seldom the scheduler looks. -/
theorem runs_iff {on : Nat → Prop} {next : Nat → Option Nat} (hn : Follows on next) {j : Job}
    {t now : Nat} (hj : j.Good on t) (hs : j.since ≤ now) (ht : t ≤ now) :
    ((tick next (some j) now).1 = true ↔ ∃ o, on o ∧ t < o ∧ o ≤ now) ∧
      ∃ j', (tick next (some j) now).2 = some j' ∧ j'.Good on now ∧ j'.since ≤ now := by
  have hsl : j.since - 60 ≤ now := by omega
  by_cases hx : j.next.any (· ≤ now) = true
  · have e : tick next (some j) now = (true, some ⟨now, next now⟩) := by simp [tick, dueAt, hx]
    rw [e]
    refine ⟨⟨fun _ => ?_, fun _ => rfl⟩, _, rfl, hn now, Nat.le_refl _⟩
    obtain ⟨x, hx, hle⟩ := (Option.any_eq_true _ _).1 hx
    exact ⟨x, (hj.1 x hx).1, (hj.1 x hx).2, by simpa using hle⟩
  · have e : tick next (some j) now = (false, some j) := by simp [tick, dueAt, hx, hsl]
    rw [e]
    have hlt : ∀ x, j.next = some x → now < x := fun x hx' => by
      rw [hx'] at hx; simpa using hx
    refine ⟨⟨by simp, fun ⟨o, a, b, c⟩ => ?_⟩, j, rfl, ⟨fun o e => ⟨(hj.1 o e).1, hlt o e⟩, ?_⟩, hs⟩
    · obtain ⟨n, e, le⟩ := hj.2 o a b
      have := hlt n e; omega
    · intro o a b; exact hj.2 o a (by omega)

/-- One whose schedule is new, or changed, doesn't run at once. -/
theorem new_waits {on : Nat → Prop} {next : Nat → Option Nat} (hn : Follows on next) (now : Nat) :
    (tick next none now).1 = false ∧
      ∃ j, (tick next none now).2 = some j ∧ j.Good on now ∧ j.since ≤ now :=
  ⟨rfl, _, rfl, hn now, Nat.le_refl _⟩

/-- **A clock that was wrong doesn't keep a job from running**: when it is set back, the
schedule is looked at anew. -/
theorem clock_back {on : Nat → Prop} {next : Nat → Option Nat} (hn : Follows on next) {j : Job}
    {now : Nat} (h : now < j.since - 60) (hx : ∀ o, j.next = some o → now < o) :
    (tick next (some j) now).1 = false ∧
      ∃ j', (tick next (some j) now).2 = some j' ∧ j'.Good on now ∧ j'.since ≤ now := by
  have h1 : j.next.any (· ≤ now) = false := by
    cases e : j.next with
    | none => rfl
    | some x => simp only [Option.any_some, decide_eq_false_iff_not]; have := hx x e; omega
  have h2 : ¬j.since - 60 ≤ now := by omega
  have : tick next (some j) now = (false, some ⟨now, next now⟩) := by
    simp [tick, dueAt, h1, h2]
  rw [this]
  exact ⟨rfl, _, rfl, hn now, Nat.le_refl _⟩

/-- `outdated`: runs are given by whether they are still running, oldest first. -/
def outdated (runs : List (String × Bool)) (keep : Nat) : List (String × Bool) :=
  (runs.take (runs.length - max keep 1)).filter fun r => !r.2

/-- **The newest runs are kept, and those that still run.** -/
theorem outdated_spec (runs : List (String × Bool)) (keep : Nat) :
    (∀ r ∈ outdated runs keep, r.2 = false) ∧ (outdated runs keep).Sublist runs ∧
      (outdated runs keep).length ≤ runs.length - max keep 1 := by
  refine ⟨fun r hr => by simpa using (List.mem_filter.1 hr).2, ?_, ?_⟩
  · exact List.filter_sublist.trans (List.take_sublist _ _)
  · refine Nat.le_trans (List.length_filter_le _ _) ?_
    simp only [List.length_take]; omega

end Ownlab.Reconcile
