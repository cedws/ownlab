/-!
# Snapshots

`ownlab-daemon/src/snapshots.rs`: what restoring a snapshot, forking it and deleting it do
to a project. Volumes have an identity here, which stands for the data that is in them.
-/

namespace Ownlab.Snapshots

structure Volume where
  name : String
  data : Nat
  size : Nat
  /-- It belongs to a database. -/
  database : Bool
  /-- The snapshot, and the volume in it, whose data is still to be copied into this one:
  `VolumeRecord::from`. Whoever is the first to attach it does. -/
  source : Option (String × String)
  deriving DecidableEq

structure Workload where
  name : String
  mounts : List String
  replicas : Nat
  generation : Nat
  /-- A snapshot to start from, and the replicas that haven't yet. -/
  resume : Option (String × List Nat)
  /-- It has been changed since, so it boots from the snapshot's disk, not its memory. -/
  afresh : Bool
  vm : Bool
  deriving DecidableEq

structure Snapshot where
  name : String
  workload : String
  mounts : List String
  volumes : List (String × Nat)
  temporary : Bool
  vm : Bool
  deriving DecidableEq

structure Project where
  volumes : List Volume
  trash : List Volume
  workloads : List Workload
  snapshots : List Snapshot
  /-- Data that isn't there yet. -/
  next : Nat

def Project.snapshot (p : Project) (name : String) : Option Snapshot :=
  p.snapshots.find? (·.name == name)

def Project.workload (p : Project) (name : String) : Option Workload :=
  p.workloads.find? (·.name == name)

def Project.set (p : Project) (w : Workload) : Project :=
  { p with workloads := p.workloads.map fun o => if o.name = w.name then w else o }

/-- `replace_volume`. -/
def replace (snapshot : String) (p : Project) : String × Nat → Option Project
  | (name, size) => match p.volumes.find? (·.name == name) with
    | none => some { p with volumes := p.volumes ++ [⟨name, p.next, size, false, some (snapshot, name)⟩], next := p.next + 1 }
    | some v => if v.database then none else some { p with
        volumes := p.volumes.filter (·.name ≠ name) ++ [⟨name, p.next, max v.size size, false,
          some (snapshot, name)⟩]
        trash := p.trash ++ p.volumes.filter (·.name = name)
        next := p.next + 1 }

/-- `restored`; `inUse` are volumes that another workload's instances have. -/
def restore (p : Project) (inUse : List String) (snapshot : String) : Option Project := do
  let s ← p.snapshot snapshot
  let w ← p.workload s.workload
  if s.volumes.any (inUse.contains ·.1) || w.vm != s.vm || (w.vm && decide (1 < w.replicas)) then none else
  let q ← s.volumes.foldlM (replace snapshot) p
  some (q.set { w with
    mounts := s.mounts, generation := w.generation + 1
    resume := some (snapshot, List.range w.replicas), afresh := false })

def own (new volume : String) : String := new ++ "-" ++ volume

/-- `forked`, and adding it. -/
def addVolume (snapshot new : String) (p : Project) : String × Nat → Option Project
  | (name, size) =>
    if p.volumes.any (·.name = own new name) then none else some { p with
      volumes := p.volumes ++ [⟨own new name, p.next, size, false, some (snapshot, name)⟩],
      next := p.next + 1 }

def fork (p : Project) (snapshot new : String) : Option Project := do
  let s ← p.snapshot snapshot
  if (p.workload new).isSome then none else
  let q ← s.volumes.foldlM (addVolume snapshot new) p
  some { q with workloads := q.workloads ++
    [⟨new, s.mounts.map (own new), 1, 1, some (snapshot, [0]), false, s.vm⟩] }

/-- `waiting`: also volumes in the trash, which can be brought back. -/
def Project.waiting (p : Project) (snapshot : String) : Bool :=
  (p.workloads.any fun w => w.resume.any (·.1 == snapshot)) ||
    (p.volumes ++ p.trash).any fun v => v.source.any (·.1 == snapshot)

/-- `deleted`. -/
def delete (p : Project) (snapshot : String) : Option Project :=
  if (p.snapshot snapshot).isNone || p.waiting snapshot then none
  else some { p with snapshots := p.snapshots.filter (·.name ≠ snapshot) }

def Workload.without (w : Workload) (gone : Nat → Bool) : Workload :=
  { w with resume := match w.resume with
      | none => none
      | some (s, slots) =>
        let left := slots.filter (! gone ·)
        if left = [] then none else some (s, left) }

/-- `Store::resumed`: a replica has made its copies. -/
def used (p : Project) (workload : String) (generation slot : Nat) (snapshot : String) :
    Option Project := do
  let w ← p.workload workload
  let (s, slots) ← w.resume
  if w.generation = generation ∧ s = snapshot ∧ slot ∈ slots then
    some (p.set (w.without (· == slot))) else none

/-- `WorkloadRecord::update` with another number of replicas. -/
def scale (p : Project) (workload : String) (replicas : Nat) : Option Project := do
  let w ← p.workload workload
  some (p.set { w.without (replicas ≤ ·) with replicas })

/-- `boot_afresh`: a VM still gets the disk, which a container has no use for. -/
def Workload.again (w : Workload) : Workload :=
  if w.vm then { w with afresh := true } else { w with resume := none }

/-- `WorkloadRecord::update` with anything that needs new instances. -/
def change (p : Project) (workload : String) (mounts : List String) : Option Project := do
  let w ← p.workload workload
  some (p.set { w.again with mounts, generation := w.generation + 1 })

def Volume.filled (v : Volume) : Volume := { v with source := none }

/-- `place_image`: an instance attaches a volume, which has its data from then on. -/
def fill (p : Project) (volume : String) : Project :=
  { p with volumes := p.volumes.map fun v => if v.name = volume then v.filled else v }

/-- `trash::take`. -/
def discard (p : Project) (volume : String) : Project :=
  { p with
    volumes := p.volumes.filter (·.name ≠ volume)
    trash := p.trash ++ p.volumes.filter (·.name = volume) }

inductive Op
  | take (s : Snapshot)
  | restore (inUse : List String) (snapshot : String)
  | fork (snapshot new : String)
  | delete (snapshot : String)
  | used (workload : String) (generation slot : Nat) (snapshot : String)
  | scale (workload : String) (replicas : Nat)
  /-- `ownlab start`: without the snapshot's memory. -/
  | boot (workload : String)
  | remove (workload : String)
  | change (workload : String) (mounts : List String)
  | fill (volume : String)
  | discard (volume : String)

/-- What is refused changes nothing. -/
def step (p : Project) : Op → Option Project
  | .take s => if (p.snapshot s.name).isSome then none else some { p with snapshots := p.snapshots ++ [s] }
  | .restore inUse s => restore p inUse s
  | .fork s new => fork p s new
  | .delete s => delete p s
  | .used w g slot s => used p w g slot s
  | .scale w n => scale p w n
  | .boot w => some { p with workloads := p.workloads.map fun o =>
      if o.name = w then o.again else o }
  | .remove w => some { p with workloads := p.workloads.filter (·.name ≠ w) }
  | .change w mounts => change p w mounts
  | .fill v => some (fill p v)
  | .discard v => some (discard p v)

/-! ## Data -/

/-- What was in a volume is still in one, or in the trash. -/
def Kept (p q : Project) : Prop :=
  (∀ v ∈ p.volumes, v ∈ q.volumes ∨ v ∈ q.trash) ∧ ∀ v ∈ p.trash, v ∈ q.trash

theorem Kept.refl (p : Project) : Kept p p := ⟨fun _ h => .inl h, fun _ h => h⟩

theorem Kept.trans {p q r : Project} (h : Kept p q) (h' : Kept q r) : Kept p r :=
  ⟨fun v hv => (h.1 v hv).elim (h'.1 v) (fun hv => .inr (h'.2 v hv)), fun v hv => h'.2 v (h.2 v hv)⟩

theorem replace_spec {n : String} {p q : Project} {v : String × Nat} (h : replace n p v = some q) : Kept p q ∧
    q.workloads = p.workloads ∧ q.snapshots = p.snapshots ∧
    ∀ o ∈ p.volumes, o.name ≠ v.1 → o ∈ q.volumes := by
  obtain ⟨name, size⟩ := v
  simp only [replace] at h
  split at h
  · injection h with h; subst h
    exact ⟨⟨fun o ho => .inl (List.mem_append_left _ ho), fun _ h => h⟩, rfl, rfl,
      fun o ho _ => List.mem_append_left _ ho⟩
  · split at h
    · cases h
    · injection h with h; subst h
      refine ⟨⟨fun o ho => ?_, fun _ h => List.mem_append_left _ h⟩, rfl, rfl, fun o ho hn => ?_⟩
      · by_cases hn : o.name = name
        · exact .inr (List.mem_append_right _ (List.mem_filter.2 ⟨ho, by simpa using hn⟩))
        · exact .inl (List.mem_append_left _ (List.mem_filter.2 ⟨ho, by simpa using hn⟩))
      · exact List.mem_append_left _ (List.mem_filter.2 ⟨ho, by simpa using hn⟩)

theorem replaces_spec {n : String} {vs : List (String × Nat)} {p q : Project}
    (h : vs.foldlM (replace n) p = some q) :
    Kept p q ∧ q.workloads = p.workloads ∧ q.snapshots = p.snapshots ∧
    ∀ o ∈ p.volumes, o.name ∉ vs.map (·.1) → o ∈ q.volumes := by
  induction vs generalizing p with
  | nil => simp only [List.foldlM_nil, Option.pure_def, Option.some.injEq] at h; subst h
           exact ⟨Kept.refl _, rfl, rfl, fun _ h _ => h⟩
  | cons v vs ih =>
    simp only [List.foldlM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨r, hr, h⟩ := h
    obtain ⟨a, b, c, d⟩ := replace_spec hr
    obtain ⟨a', b', c', d'⟩ := ih h
    refine ⟨a.trans a', b'.trans b, c'.trans c, fun o ho hn => ?_⟩
    simp only [List.map_cons, List.mem_cons, not_or] at hn
    exact d' o (d o ho hn.1) hn.2

/-- **Going back to a snapshot loses nothing**: what is in the volumes now goes to the
trash, and only of those that the snapshot has. -/
theorem restore_spec {p q : Project} {inUse : List String} {name : String}
    (h : restore p inUse name = some q) : Kept p q ∧ ∃ s ∈ p.snapshots, s.name = name ∧
      ∀ v ∈ p.volumes, v.name ∉ s.volumes.map (·.1) ∨ v.name ∈ inUse → v ∈ q.volumes := by
  unfold restore at h
  simp only [Option.bind_eq_bind, Option.bind_eq_some_iff] at h
  obtain ⟨s, hs, w, _, h⟩ := h
  split at h
  · cases h
  · rename_i hu
    simp only [Bool.or_eq_true, not_or] at hu
    replace hu := hu.1.1
    simp only [Option.bind_eq_some_iff] at h
    obtain ⟨r, hr, h⟩ := h
    injection h with h; subst h
    obtain ⟨a, _, _, d⟩ := replaces_spec hr
    refine ⟨a, s, List.mem_of_find?_eq_some hs, by simpa using List.find?_some hs, fun v hv hn => ?_⟩
    refine d v hv fun hm => hn.elim (· hm) fun hi => hu ?_
    obtain ⟨x, hx, e⟩ := List.mem_map.1 hm
    exact List.any_eq_true.2 ⟨x, hx, by simpa [e] using hi⟩

theorem adds_spec {n new : String} {vs : List (String × Nat)} {p q : Project}
    (h : vs.foldlM (addVolume n new) p = some q) :
    (∀ v ∈ p.volumes, v ∈ q.volumes) ∧ q.trash = p.trash ∧ q.workloads = p.workloads ∧
      q.snapshots = p.snapshots ∧ ∀ v ∈ vs, ∀ o ∈ p.volumes, o.name ≠ own new v.1 := by
  induction vs generalizing p with
  | nil => simp only [List.foldlM_nil, Option.pure_def, Option.some.injEq] at h; subst h
           exact ⟨fun _ h => h, rfl, rfl, rfl, by simp⟩
  | cons v vs ih =>
    simp only [List.foldlM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨r, hr, h⟩ := h
    unfold addVolume at hr
    simp only at hr
    split at hr
    · cases hr
    · rename_i hn
      injection hr with hr; subst hr
      obtain ⟨a, b, c, d, e⟩ := ih h
      refine ⟨fun o ho => a o (List.mem_append_left _ ho), b, c, d, ?_⟩
      intro x hx o ho
      rcases List.mem_cons.1 hx with rfl | hx
      · intro he; exact hn (List.any_eq_true.2 ⟨o, ho, by simpa using he⟩)
      · exact e x hx o (List.mem_append_left _ ho)

/-- **A fork shares nothing with what it was made from**: all volumes stay as they are, and
those it mounts weren't there before. -/
theorem fork_spec {p q : Project} {name new : String} (h : fork p name new = some q)
    (hm : ∀ s ∈ p.snapshots, ∀ m ∈ s.mounts, m ∈ s.volumes.map (·.1)) :
    (∀ v ∈ p.volumes, v ∈ q.volumes) ∧ q.trash = p.trash ∧ (∀ w ∈ p.workloads, w ∈ q.workloads) ∧
      ∃ w ∈ q.workloads, w.name = new ∧ ∀ m ∈ w.mounts, ∀ v ∈ p.volumes, v.name ≠ m := by
  unfold fork at h
  simp only [Option.bind_eq_bind, Option.bind_eq_some_iff] at h
  obtain ⟨s, hs, h⟩ := h
  split at h
  · cases h
  · simp only [Option.bind_eq_some_iff] at h
    obtain ⟨r, hr, h⟩ := h
    injection h with h; subst h
    obtain ⟨a, b, c, _, e⟩ := adds_spec hr
    refine ⟨a, b, fun w hw => List.mem_append_left _ (c ▸ hw), _,
      List.mem_append_right _ (List.mem_singleton_self _), rfl, fun m hw v hv => ?_⟩
    obtain ⟨m', hw', rfl⟩ := List.mem_map.1 hw
    obtain ⟨x, hx, rfl⟩ := List.mem_map.1 (hm s (List.mem_of_find?_eq_some hs) m' hw')
    exact e x hx v hv

/-! ## What is waited for -/

/-- Each workload that is to start from a snapshot will find it, and has a replica that is
to: so a snapshot can be deleted once those have started. -/
def Ready (p : Project) : Prop :=
  ∀ w ∈ p.workloads, ∀ s slots, w.resume = some (s, slots) →
    (∃ x ∈ p.snapshots, x.name = s) ∧ slots ≠ [] ∧ ∀ i ∈ slots, i < w.replicas

theorem mem_set {p : Project} {w o : Workload} (h : o ∈ (p.set w).workloads) :
    o = w ∨ o ∈ p.workloads := by
  obtain ⟨x, hx, rfl⟩ := List.mem_map.1 h
  split
  · exact .inl rfl
  · exact .inr hx

theorem without_resume {w : Workload} {gone : Nat → Bool} {s : String} {slots : List Nat}
    (h : (w.without gone).resume = some (s, slots)) :
    slots ≠ [] ∧ ∃ all, w.resume = some (s, all) ∧ slots = all.filter (! gone ·) := by
  unfold Workload.without at h
  simp only at h
  split at h
  · cases h
  · rename_i s' all hr
    split at h
    · cases h
    · rename_i hne
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact ⟨hne, all, hr, rfl⟩

theorem again_spec (w : Workload) : w.again.replicas = w.replicas ∧
    ∀ {r}, w.again.resume = some r → w.resume = some r := by
  unfold Workload.again; split <;> simp

/-- **A workload that is to start from a snapshot finds it**, whatever is restored, forked,
deleted or scaled meanwhile. (Workloads have at least one replica.) -/
theorem step_ready {p q : Project} {op : Op} (h : step p op = some q) (hp : Ready p)
    (hr : ∀ w ∈ p.workloads, 0 < w.replicas) : Ready q := by
  have mem : ∀ {n w}, p.workload n = some w → w ∈ p.workloads := fun h => List.mem_of_find?_eq_some h
  cases op with
  | take s =>
    simp only [step] at h; split at h
    · cases h
    · injection h with h; subst h
      intro w hw n slots hs
      obtain ⟨⟨x, hx, e⟩, b⟩ := hp w hw n slots hs
      exact ⟨⟨x, List.mem_append_left _ hx, e⟩, b⟩
  | restore inUse name =>
    simp only [step, restore, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨s, hs, w, hw, h⟩ := h
    split at h
    · cases h
    · simp only [Option.bind_eq_some_iff] at h
      obtain ⟨r, hr', h⟩ := h
      injection h with h; subst h
      obtain ⟨_, b, c, _⟩ := replaces_spec hr'
      intro o ho n slots hn
      have snaps : ∀ w, (r.set w).snapshots = p.snapshots := fun _ => c
      rw [snaps]
      rcases mem_set ho with rfl | ho
      · simp only [Option.some.injEq, Prod.mk.injEq] at hn
        obtain ⟨rfl, rfl⟩ := hn
        refine ⟨⟨s, List.mem_of_find?_eq_some hs, by simpa using List.find?_some hs⟩, ?_, ?_⟩
        · have := hr w (mem hw)
          intro he; rw [List.range_eq_nil] at he; omega
        · intro i hi; exact List.mem_range.1 hi
      · rw [b] at ho; exact hp o ho n slots hn
  | fork name new =>
    simp only [step, fork, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨s, hs, h⟩ := h
    split at h
    · cases h
    · simp only [Option.bind_eq_some_iff] at h
      obtain ⟨r, hr', h⟩ := h
      injection h with h; subst h
      obtain ⟨_, _, c, d, _⟩ := adds_spec hr'
      intro o ho n slots hn
      simp only [d]
      rcases List.mem_append.1 ho with ho | ho
      · rw [c] at ho; exact hp o ho n slots hn
      · rw [List.mem_singleton] at ho; subst ho
        simp only [Option.some.injEq, Prod.mk.injEq] at hn
        obtain ⟨rfl, rfl⟩ := hn
        exact ⟨⟨s, List.mem_of_find?_eq_some hs, by simpa using List.find?_some hs⟩, by simp, by simp⟩
  | delete name =>
    simp only [step, delete] at h
    split at h
    · cases h
    · rename_i hw
      injection h with h; subst h
      intro w hm n slots hn
      obtain ⟨⟨x, hx, e⟩, b⟩ := hp w hm n slots hn
      refine ⟨⟨x, List.mem_filter.2 ⟨hx, ?_⟩, e⟩, b⟩
      simp only [ne_eq, decide_eq_true_eq]
      rintro rfl
      refine hw ?_
      rw [Bool.or_eq_true]; right
      rw [Project.waiting, Bool.or_eq_true]; left
      exact List.any_eq_true.2 ⟨w, hm, by simp [hn, e]⟩
  | used w g slot name =>
    simp only [step, used, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨o, ho, ⟨s, slots⟩, _, h⟩ := h
    simp only at h
    split at h
    · injection h with h; subst h
      intro x hx n left hn
      rcases mem_set hx with rfl | hx
      · obtain ⟨hne, all, ha, rfl⟩ := without_resume hn
        obtain ⟨a, _, c⟩ := hp o (mem ho) n all ha
        exact ⟨a, hne, fun i hi => c i (List.mem_filter.1 hi).1⟩
      · exact hp x hx n left hn
    · cases h
  | scale w replicas =>
    simp only [step, scale, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨o, ho, h⟩ := h
    injection h with h; subst h
    intro x hx n left hn
    rcases mem_set hx with rfl | hx
    · obtain ⟨hne, all, ha, rfl⟩ := without_resume (w := o) hn
      refine ⟨(hp o (mem ho) n all ha).1, hne, fun i hi => ?_⟩
      have := (List.mem_filter.1 hi).2
      simp only [Bool.not_eq_true', decide_eq_false_iff_not] at this
      show i < replicas
      omega
    · exact hp x hx n left hn
  | boot name =>
    injection h with h; subst h
    intro x hx n left hn
    obtain ⟨o, ho, rfl⟩ := List.mem_map.1 hx
    split at hn
    · rename_i he; simp only [he, ↓reduceIte, (again_spec o).1]
      exact hp o ho n left ((again_spec o).2 hn)
    · rename_i hne; simp only [hne, ↓reduceIte]; exact hp o ho n left hn
  | change name mounts =>
    simp only [step, change, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨o, ho, h⟩ := h
    injection h with h; subst h
    intro x hx n left hn
    rcases mem_set hx with rfl | hx
    · simp only [(again_spec o).1]
      exact hp o (mem ho) n left ((again_spec o).2 hn)
    · exact hp x hx n left hn
  | fill v => injection h with h; subst h; exact hp
  | discard v => injection h with h; subst h; exact hp
  | remove name =>
    injection h with h; subst h
    exact fun x hx n left hn => hp x (List.mem_filter.1 hx).1 n left hn

/-! ## What volumes are to hold -/

/-- **A volume is never just gone, nor empty**: whatever is done, it is as it was, with what
it is still to be filled from, or in the trash like that; or it has been filled. -/
theorem step_kept {p q : Project} {op : Op} (h : step p op = some q) :
    (∀ v ∈ p.volumes, v ∈ q.volumes ∨ v ∈ q.trash ∨ op = .fill v.name ∧ v.filled ∈ q.volumes) ∧
      ∀ v ∈ p.trash, v ∈ q.trash := by
  have same {q : Project} (hv : q.volumes = p.volumes) (ht : q.trash = p.trash) :
      (∀ v ∈ p.volumes, v ∈ q.volumes ∨ v ∈ q.trash ∨ op = .fill v.name ∧ v.filled ∈ q.volumes) ∧
        ∀ v ∈ p.trash, v ∈ q.trash :=
    ⟨fun v hm => .inl (hv ▸ hm), fun v hm => ht ▸ hm⟩
  cases op with
  | take s =>
    simp only [step] at h; split at h
    · cases h
    · injection h with h; subst h; exact same rfl rfl
  | restore inUse name =>
    have := (restore_spec h).1
    exact ⟨fun v hv => (this.1 v hv).imp_right .inl, this.2⟩
  | fork name new =>
    simp only [step, fork, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨s, _, h⟩ := h
    split at h
    · cases h
    · simp only [Option.bind_eq_some_iff] at h
      obtain ⟨r, hr, h⟩ := h
      injection h with h; subst h
      obtain ⟨a, b, _⟩ := adds_spec hr
      exact ⟨fun v hv => .inl (a v hv), fun v hv => b ▸ hv⟩
  | delete name =>
    simp only [step, delete] at h
    split at h
    · cases h
    · injection h with h; subst h; exact same rfl rfl
  | used w g slot name =>
    simp only [step, used, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨_, _, _, _, h⟩ := h
    split at h
    · injection h with h; subst h; exact same rfl rfl
    · cases h
  | scale w n =>
    simp only [step, scale, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨_, _, h⟩ := h
    injection h with h; subst h; exact same rfl rfl
  | boot w => injection h with h; subst h; exact same rfl rfl
  | remove w => injection h with h; subst h; exact same rfl rfl
  | change w mounts =>
    simp only [step, change, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨_, _, h⟩ := h
    injection h with h; subst h; exact same rfl rfl
  | fill name =>
    injection h with h; subst h
    refine ⟨fun v hv => ?_, fun _ h => h⟩
    by_cases hn : v.name = name
    · subst hn
      exact .inr (.inr ⟨rfl, List.mem_map.2 ⟨v, hv, by simp⟩⟩)
    · exact .inl (List.mem_map.2 ⟨v, hv, by simp [hn]⟩)
  | discard name =>
    injection h with h; subst h
    refine ⟨fun v hv => ?_, fun v h => List.mem_append_left _ h⟩
    by_cases hn : v.name = name
    · exact .inr (.inl (List.mem_append_right _ (List.mem_filter.2 ⟨hv, by simpa using hn⟩)))
    · exact .inl (List.mem_filter.2 ⟨hv, by simpa using hn⟩)

/-- There is a volume of that name, to be filled from the snapshot's. -/
def Pending (q : Project) (name snapshot volume : String) : Prop :=
  ∃ v ∈ q.volumes, v.name = name ∧ v.source = some (snapshot, volume)

theorem replace_pending {n : String} {p q : Project} {v : String × Nat}
    (h : replace n p v = some q) :
    Pending q v.1 n v.1 ∧ ∀ x, Pending p x n x → Pending q x n x := by
  obtain ⟨name, size⟩ := v
  have new : ∀ {l : List Volume} {d z}, ∃ v ∈ l ++ [(⟨name, d, z, false, some (n, name)⟩ : Volume)],
      v.name = name ∧ v.source = some (n, name) :=
    ⟨_, List.mem_append_right _ (List.mem_singleton_self _), rfl, rfl⟩
  have hp : Pending q name n name := by
    simp only [replace] at h
    split at h
    · injection h with h; subst h; exact new
    · split at h
      · cases h
      · injection h with h; subst h; exact new
  refine ⟨hp, fun x ⟨o, ho, e, hs⟩ => ?_⟩
  by_cases hx : x = name
  · subst hx; exact hp
  · exact ⟨o, (replace_spec h).2.2.2 o ho (by simpa [e] using hx), e, hs⟩

/-- **Each volume of a snapshot that was gone back to is filled from it**, by whoever attaches
it first, whatever becomes of the workload until then (`step_kept`). -/
theorem restore_pending {p q : Project} {inUse : List String} {name : String}
    (h : restore p inUse name = some q) :
    ∃ s ∈ p.snapshots, s.name = name ∧ ∀ x ∈ s.volumes, Pending q x.1 name x.1 := by
  simp only [restore, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
  obtain ⟨s, hs, w, _, h⟩ := h
  split at h
  · cases h
  · simp only [Option.bind_eq_some_iff] at h
    obtain ⟨r, hr, h⟩ := h
    injection h with h; subst h
    refine ⟨s, List.mem_of_find?_eq_some hs, by simpa using List.find?_some hs, ?_⟩
    suffices ∀ (vs : List (String × Nat)) (p : Project), vs.foldlM (replace name) p = some r →
        (∀ x ∈ vs, Pending r x.1 name x.1) ∧ ∀ x, Pending p x name x → Pending r x name x from
      (this _ _ hr).1
    intro vs
    induction vs with
    | nil =>
      intro p h
      simp only [List.foldlM_nil, Option.pure_def, Option.some.injEq] at h
      subst h; simp
    | cons v vs ih =>
      intro p h
      simp only [List.foldlM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
      obtain ⟨t, ht, h⟩ := h
      obtain ⟨a, b⟩ := replace_pending ht
      obtain ⟨c, d⟩ := ih t h
      refine ⟨fun x hx => ?_, fun x hx => d x (b x hx)⟩
      rcases List.mem_cons.1 hx with rfl | hx
      · exact d _ a
      · exact c x hx

/-- What volumes are to be filled from is there. -/
def Found (p : Project) : Prop :=
  ∀ v ∈ p.volumes ++ p.trash, ∀ r, v.source = some r →
    ∃ x ∈ p.snapshots, x.name = r.1 ∧ r.2 ∈ x.volumes.map (·.1)

theorem replaces_sources {n : String} {vs : List (String × Nat)} {p q : Project}
    (h : vs.foldlM (replace n) p = some q) : ∀ v ∈ q.volumes ++ q.trash,
      v ∈ p.volumes ++ p.trash ∨ ∃ x ∈ vs, v.source = some (n, x.1) := by
  induction vs generalizing p with
  | nil =>
    simp only [List.foldlM_nil, Option.pure_def, Option.some.injEq] at h
    subst h; exact fun v hv => .inl hv
  | cons x vs ih =>
    simp only [List.foldlM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨r, hr, h⟩ := h
    intro v hv
    rcases ih h v hv with hv | ⟨y, hy, e⟩
    · obtain ⟨name, size⟩ := x
      simp only [replace] at hr
      split at hr
      · injection hr with hr; subst hr
        simp only [List.mem_append, List.mem_singleton] at hv ⊢
        rcases hv with (hv | rfl) | hv
        · exact .inl (.inl hv)
        · exact .inr ⟨_, List.mem_cons_self, rfl⟩
        · exact .inl (.inr hv)
      · split at hr
        · cases hr
        · injection hr with hr; subst hr
          simp only [List.mem_append, List.mem_singleton, List.mem_filter] at hv ⊢
          rcases hv with (hv | rfl) | hv | hv
          · exact .inl (.inl hv.1)
          · exact .inr ⟨_, List.mem_cons_self, rfl⟩
          · exact .inl (.inr hv)
          · exact .inl (.inl hv.1)
    · exact .inr ⟨y, List.mem_cons_of_mem _ hy, e⟩

theorem adds_sources {n new : String} {vs : List (String × Nat)} {p q : Project}
    (h : vs.foldlM (addVolume n new) p = some q) : ∀ v ∈ q.volumes ++ q.trash,
      v ∈ p.volumes ++ p.trash ∨ ∃ x ∈ vs, v.source = some (n, x.1) := by
  induction vs generalizing p with
  | nil =>
    simp only [List.foldlM_nil, Option.pure_def, Option.some.injEq] at h
    subst h; exact fun v hv => .inl hv
  | cons x vs ih =>
    simp only [List.foldlM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨r, hr, h⟩ := h
    intro v hv
    rcases ih h v hv with hv | ⟨y, hy, e⟩
    · simp only [addVolume] at hr
      split at hr
      · cases hr
      · injection hr with hr; subst hr
        simp only [List.mem_append, List.mem_singleton] at hv ⊢
        rcases hv with (hv | rfl) | hv
        · exact .inl (.inl hv)
        · exact .inr ⟨_, List.mem_cons_self, rfl⟩
        · exact .inl (.inr hv)
    · exact .inr ⟨y, List.mem_cons_of_mem _ hy, e⟩

/-- **The snapshot that a volume is to be filled from stays** until it has been. -/
theorem step_found {p q : Project} {op : Op} (h : step p op = some q) (hp : Found p) :
    Found q := by
  have from' {n : String} {s : Snapshot} {vs : List Volume} (hs : p.snapshot n = some s)
      (hv : ∀ v ∈ vs, v ∈ p.volumes ++ p.trash ∨ ∃ x ∈ s.volumes, v.source = some (n, x.1)) :
      ∀ v ∈ vs, ∀ r, v.source = some r →
        ∃ x ∈ p.snapshots, x.name = r.1 ∧ r.2 ∈ x.volumes.map (·.1) := by
    intro v hm r hr
    rcases hv v hm with hv | ⟨x, hx, e⟩
    · exact hp v hv r hr
    · rw [e] at hr; injection hr with hr; subst hr
      exact ⟨s, List.mem_of_find?_eq_some hs, by simpa using List.find?_some hs,
        List.mem_map_of_mem hx⟩
  cases op with
  | take s =>
    simp only [step] at h; split at h
    · cases h
    · injection h with h; subst h
      intro v hv r hr
      obtain ⟨x, hx, e⟩ := hp v hv r hr
      exact ⟨x, List.mem_append_left _ hx, e⟩
  | restore inUse name =>
    simp only [step, restore, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨s, hs, w, _, h⟩ := h
    split at h
    · cases h
    · simp only [Option.bind_eq_some_iff] at h
      obtain ⟨r, hr, h⟩ := h
      injection h with h; subst h
      have := from' hs (replaces_sources hr)
      rw [← (replaces_spec hr).2.2.1] at this
      exact this
  | fork name new =>
    simp only [step, fork, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨s, hs, h⟩ := h
    split at h
    · cases h
    · simp only [Option.bind_eq_some_iff] at h
      obtain ⟨r, hr, h⟩ := h
      injection h with h; subst h
      have := from' hs (adds_sources hr)
      rw [← (adds_spec hr).2.2.2.1] at this
      exact this
  | delete name =>
    simp only [step, delete] at h
    split at h
    · cases h
    · rename_i hw
      injection h with h; subst h
      intro v hv r hr
      obtain ⟨x, hx, e, hm⟩ := hp v hv r hr
      refine ⟨x, List.mem_filter.2 ⟨hx, ?_⟩, e, hm⟩
      simp only [ne_eq, decide_eq_true_eq]
      rintro rfl
      refine hw ?_
      rw [Bool.or_eq_true]; right
      rw [Project.waiting, Bool.or_eq_true]; right
      exact List.any_eq_true.2 ⟨v, hv, by simp [hr, e]⟩
  | used w g slot name =>
    simp only [step, used, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨_, _, _, _, h⟩ := h
    split at h
    · injection h with h; subst h; exact hp
    · cases h
  | scale w n =>
    simp only [step, scale, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨_, _, h⟩ := h
    injection h with h; subst h; exact hp
  | boot w => injection h with h; subst h; exact hp
  | remove w => injection h with h; subst h; exact hp
  | change w mounts =>
    simp only [step, change, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨_, _, h⟩ := h
    injection h with h; subst h; exact hp
  | fill name =>
    injection h with h; subst h
    intro v hv r hr
    rcases List.mem_append.1 hv with hv | hv
    · obtain ⟨o, ho, rfl⟩ := List.mem_map.1 hv
      split at hr
      · cases hr
      · exact hp o (List.mem_append_left _ ho) r hr
    · exact hp v (List.mem_append_right _ hv) r hr
  | discard name =>
    injection h with h; subst h
    intro v hv r hr
    refine hp v ?_ r hr
    simp only [discard, List.mem_append, List.mem_filter] at hv ⊢
    rcases hv with hv | hv | hv
    · exact .inl hv.1
    · exact .inr hv
    · exact .inl hv.1

end Ownlab.Snapshots
