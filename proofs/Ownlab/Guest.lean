/-!
# The guest's init

`ownlab-guest/src/`: who a container runs as (`user.rs`), being told to stop while it is still
starting (`Main` in `lib.rs`), and whose exit code is whose (`reaper.rs`).
-/

namespace Ownlab.Guest

/-! ## Who it runs as -/

/-- What an image's `User` names. -/
inductive Id
  | num (n : Nat)
  | name (s : String)
  deriving DecidableEq

/-- A line of `/etc/passwd`. -/
structure User where
  name : String
  uid : Nat
  gid : Nat

/-- The user, and the group it is in if none is named. -/
def who (users : List User) : Id → Option (Nat × Nat)
  | .num n => some (n, ((users.find? (·.uid = n)).map (·.gid)).getD 0)
  | .name s => (users.find? (·.name = s)).map fun u => (u.uid, u.gid)

/-- `find`: `groups` is `/etc/group`. What isn't there can't be run as. -/
def find (users : List User) (groups : List (String × Nat)) (user : Id) (group : Option Id) :
    Option (Nat × Nat) :=
  match who users user, group with
  | none, _ => none
  | some w, none => some w
  | some w, some (.num g) => some (w.1, g)
  | some w, some (.name s) => (groups.find? (·.1 = s)).map fun g => (w.1, g.2)

/-- **A container is root only if its image says so**, or has a user with root's number. -/
theorem not_root {users : List User} {groups : List (String × Nat)} {user : Id}
    {group : Option Id} {g : Nat} (h : find users groups user group = some (0, g)) :
    user = .num 0 ∨ ∃ u ∈ users, user = .name u.name ∧ u.uid = 0 := by
  have hw : ∃ gid, who users user = some (0, gid) := by
    unfold find at h
    split at h
    · cases h
    · rename_i w hw; exact ⟨g, hw.trans h⟩
    · rename_i w _ hw; injection h with h; cases w; cases h; exact ⟨_, hw⟩
    · rename_i w _ hw
      simp only [Option.map_eq_some_iff, Prod.mk.injEq] at h
      obtain ⟨_, _, hz, _⟩ := h; cases w; cases hz; exact ⟨_, hw⟩
  obtain ⟨gid, h⟩ := hw
  cases user with
  | num n => simp only [who, Option.some.injEq, Prod.mk.injEq] at h; exact .inl (by rw [h.1])
  | name s =>
    simp only [who, Option.map_eq_some_iff, Prod.mk.injEq] at h
    obtain ⟨u, hu, hz, _⟩ := h
    refine .inr ⟨u, List.mem_of_find?_eq_some hu, ?_, hz⟩
    have := List.find?_some hu
    simp only [decide_eq_true_eq] at this
    rw [this]

/-- **A number that the image knows nothing of is in root's group**, as with other runtimes:
images give that group what any user may need. -/
theorem unknown_number {users : List User} {groups : List (String × Nat)} {n : Nat}
    (h : ∀ u ∈ users, u.uid ≠ n) : find users groups (.num n) none = some (n, 0) := by
  have : users.find? (·.uid = n) = none := by simpa [List.find?_eq_none] using h
  simp [find, who, this]

/-! ## Being told to stop -/

inductive Main
  | starting | stopRequested | running
  deriving DecidableEq

inductive Event
  /-- The workload has started. -/
  | started
  /-- The daemon asks for it to stop. -/
  | stop
  deriving DecidableEq

/-- `Main::started` and `Main::stop`, and whether the workload is told to stop then. -/
def Main.on : Main → Event → Main × Bool
  | .stopRequested, .started => (.running, true)
  | _, .started => (.running, false)
  | .running, .stop => (.running, true)
  | _, .stop => (.stopRequested, false)

/-- Whether the workload is told, at each event. -/
def told : Main → List Event → List Bool
  | _, [] => []
  | m, e :: l => (m.on e).2 :: told (m.on e).1 l

theorem told_running {l : List Event} (h : .stop ∈ l) : true ∈ told .running l := by
  induction l with
  | nil => cases h
  | cons e l ih =>
    cases e with
    | stop => simp [told, Main.on]
    | started =>
      have : Event.stop ∈ l := by simpa using h
      simp [told, Main.on, ih this]

/-- **A request to stop is never lost**, also if it comes before the workload has started. -/
theorem stop_kept {l : List Event} (hs : .started ∈ l) (h : .stop ∈ l) :
    true ∈ told .starting l := by
  have waiting : ∀ l : List Event, .started ∈ l → true ∈ told .stopRequested l := by
    intro l
    induction l with
    | nil => intro h; cases h
    | cons e l ih =>
      intro h
      cases e with
      | started => simp [told, Main.on]
      | stop => simp [told, Main.on, ih (by simpa using h)]
  cases l with
  | nil => cases h
  | cons e l =>
    cases e with
    | stop => simp [told, Main.on, waiting l (by simpa using hs)]
    | started => simp [told, Main.on, told_running (by simpa using h : Event.stop ∈ l)]

/-! ## Whose exit code it is

The reaper waits for any child, and then looks up who wants to know. That is done under the
lock that is held while a program is started and entered. -/

structure Reaper where
  /-- Processes, and which program each is. -/
  alive : List (Nat × Nat)
  /-- Waited for, and not yet looked up. -/
  ended : Option (Nat × Nat)
  /-- Started, and not yet entered: the lock is held. -/
  entering : Option (Nat × Nat)
  /-- Who wants to know of which process. -/
  waiters : List (Nat × Nat)
  /-- Who was told of the end of which program. -/
  told : List (Nat × Nat)

def Reaper.has (r : Reaper) (pid : Nat) : Prop :=
  (∃ j, (pid, j) ∈ r.alive) ∨ (∃ j, r.ended = some (pid, j))

/-- The kernel gives a process a number that none has, and, as it counts on, not that of one
that has only just ended. -/
inductive Step : Reaper → Reaper → Prop
  | spawn {r : Reaper} {pid job : Nat} : r.entering = none → ¬r.has pid →
      Step r { r with alive := (pid, job) :: r.alive, entering := some (pid, job) }
  | enter {r : Reaper} {pid job : Nat} : r.entering = some (pid, job) →
      Step r { r with entering := none, waiters := (pid, job) :: r.waiters }
  /-- A program starts another, which nobody here wants to know of. -/
  | orphan {r : Reaper} {pid : Nat} : ¬r.has pid →
      Step r { r with alive := (pid, 0) :: r.alive }
  | wait {r : Reaper} {pid job : Nat} : r.ended = none → (pid, job) ∈ r.alive →
      Step r { r with alive := r.alive.filter (·.1 ≠ pid), ended := some (pid, job) }
  | tell {r : Reaper} {pid job : Nat} : r.ended = some (pid, job) → r.entering = none →
      Step r { r with
        ended := none
        waiters := r.waiters.filter (·.1 ≠ pid)
        told := (r.waiters.filter (·.1 = pid)).map (fun w => (w.2, job)) ++ r.told }

structure Reaper.Good (r : Reaper) : Prop where
  one : ∀ p j k, (p, j) ∈ r.alive → (p, k) ∈ r.alive → j = k
  gone : ∀ p j, r.ended = some (p, j) → ∀ k, (p, k) ∉ r.alive
  /-- Who waits, waits for a process that is there, and that is the one. -/
  waits : ∀ p j, (p, j) ∈ r.waiters → (p, j) ∈ r.alive ∨ r.ended = some (p, j)
  enters : ∀ p j, r.entering = some (p, j) → (p, j) ∈ r.alive ∨ r.ended = some (p, j)
  told : ∀ w ∈ r.told, w.1 = w.2

theorem Step.good {r r' : Reaper} (h : Step r r') (g : r.Good) : r'.Good := by
  have new {pid job : Nat} (hf : ¬r.has pid) :
      (∀ p j k, (p, j) ∈ (pid, job) :: r.alive → (p, k) ∈ (pid, job) :: r.alive → j = k) ∧
      (∀ p j, r.ended = some (p, j) → ∀ k, (p, k) ∉ (pid, job) :: r.alive) := by
    simp only [Reaper.has, not_or, not_exists] at hf
    refine ⟨fun p j k a b => ?_, fun p j e k a => ?_⟩
    · rcases List.mem_cons.1 a with a | a <;> rcases List.mem_cons.1 b with b | b
      · cases a; cases b; rfl
      · cases a; exact absurd b (hf.1 k)
      · cases b; exact absurd a (hf.1 j)
      · exact g.one p j k a b
    · rcases List.mem_cons.1 a with a | a
      · cases a; exact hf.2 j e
      · exact g.gone p j e k a
  cases h with
  | spawn he hf =>
    refine ⟨(new hf).1, (new hf).2, fun p j w => ?_, fun p j e => ?_, g.told⟩
    · exact (g.waits p j w).imp_left (List.mem_cons_of_mem _)
    · injection e with e; exact .inl (e ▸ List.mem_cons_self)
  | enter he =>
    refine ⟨g.one, g.gone, fun p j w => ?_, (fun _ _ e => by cases e), g.told⟩
    rcases List.mem_cons.1 w with w | w
    · cases w; exact g.enters _ _ he
    · exact g.waits p j w
  | orphan hf =>
    exact ⟨(new hf).1, (new hf).2, fun p j w => (g.waits p j w).imp_left (List.mem_cons_of_mem _),
      fun p j e => (g.enters p j e).imp_left (List.mem_cons_of_mem _), g.told⟩
  | @wait pid job he hm =>
    have still {p j : Nat} (h : (p, j) ∈ r.alive ∨ r.ended = some (p, j)) :
        (p, j) ∈ r.alive.filter (·.1 ≠ pid) ∨ some (pid, job) = some (p, j) := by
      rcases h with h | h
      · by_cases hp : p = pid
        · subst hp; rw [g.one p j job h hm]; exact .inr rfl
        · exact .inl (List.mem_filter.2 ⟨h, by simpa using hp⟩)
      · rw [he] at h; cases h
    refine ⟨fun p j k a b => g.one p j k (List.mem_filter.1 a).1 (List.mem_filter.1 b).1,
      fun p j e k a => ?_, fun p j w => still (g.waits p j w),
      fun p j e => still (g.enters p j e), g.told⟩
    injection e with e; cases e
    simpa using (List.mem_filter.1 a).2
  | @tell pid job he hn =>
    refine ⟨g.one, (fun _ _ e => by cases e), fun p j w => ?_, fun p j e => ?_, fun w hw => ?_⟩
    · obtain ⟨w, hp⟩ := List.mem_filter.1 w
      refine (g.waits p j w).imp_right fun e => ?_
      rw [he] at e; cases e; simp at hp
    · simp only [hn] at e; cases e
    · rcases List.mem_append.1 hw with hw | hw
      · obtain ⟨⟨p, j⟩, hm, rfl⟩ := List.mem_map.1 hw
        obtain ⟨hin, hp⟩ := List.mem_filter.1 hm
        simp only [decide_eq_true_eq] at hp
        subst hp
        rcases g.waits p j hin with a | a
        · exact absurd a (g.gone p job he j)
        · rw [he] at a; cases a; rfl
      · exact g.told w hw

/-- **Nobody is told of another program's end**: an exit code is that of what was run. -/
theorem told_own {r r' : Reaper} (h : Step r r') (g : r.Good) : ∀ w ∈ r'.told, w.1 = w.2 :=
  (h.good g).told

/-- **Who waits is told** once the program has ended: what it waits for was not looked up
before it was entered. -/
theorem told_all {r : Reaper} {pid job : Nat} (he : r.ended = some (pid, job))
    (hn : r.entering = none) (hw : (pid, job) ∈ r.waiters) :
    ∃ r', Step r r' ∧ (job, job) ∈ r'.told :=
  ⟨_, .tell he hn, List.mem_append_left _
    (List.mem_map.2 ⟨(pid, job), List.mem_filter.2 ⟨hw, by simp⟩, rfl⟩)⟩

end Ownlab.Guest
