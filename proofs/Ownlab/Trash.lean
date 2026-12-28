/-!
# Volumes and buckets, and the trash (`ownlab-daemon/src/trash.rs`)

The records are in the store, and what is in volumes and buckets is on disk, in
files that are named after them. What is deleted goes to the trash: its record
first, then its data. The daemon can stop between any two steps, and a step can
fail. An entry of the trash therefore says in whose place its data may still be.
-/

namespace Ownlab.Trash

/-- Where a volume's (by its drive and name) or a bucket's data is while it is live. -/
abbrev Place := String
abbrev Id := Nat
/-- What a volume or a bucket has in it. -/
abbrev Data := Nat

inductive Loc
  | at (p : Place) | trash (i : Id)
  deriving DecidableEq, Repr

structure World where
  /-- What the project has. -/
  live : Place → Bool
  /-- `Project::trash`, with `TrashRecord::at`. -/
  trash : Id → Option (Option Place)
  disk : Loc → Option Data

def World.empty : World := ⟨fun _ => false, fun _ => none, fun _ => none⟩

def set [DecidableEq α] (f : α → β) (a : α) (b : β) : α → β := fun x => if x = a then b else f x

@[simp] theorem set_same [DecidableEq α] (f : α → β) (a : α) (b : β) : set f a b a = b := by
  simp [set]

theorem set_ne [DecidableEq α] {f : α → β} {a x : α} {b : β} (h : x ≠ a) : set f a b x = f x := by
  simp [set, h]

/-- What happens at once: a change of the records, or one file that is renamed or
removed. Changes that are saved together are several steps here, so there are more
moments to stop at than there really are. -/
inductive Step
  /-- To the trash, as `i`. A new one takes its place at once, or none does. -/
  | delete (p : Place) (i : Id) (new : Bool)
  /-- `move_data`: does nothing if it was done before. -/
  | moveIn (i : Id)
  /-- Its data is in the trash. -/
  | settled (i : Id)
  /-- Its data is about to be at `p`. -/
  | mark (i : Id) (p : Place)
  | moveOut (i : Id) (p : Place)
  /-- The entry becomes what is live at `p`. -/
  | adopt (i : Id) (p : Place)
  | create (p : Place)
  /-- An instance, or a client, writes to it. -/
  | write (p : Place) (d : Data)
  | erase (i : Id)
  | forget (i : Id)
  deriving Repr

def Step.run (w : World) : Step → World
  | .delete p i new => { w with live := set w.live p new, trash := set w.trash i (some (some p)) }
  | .moveIn i => match w.trash i, w.disk (.trash i) with
    | some (some p), none =>
      { w with disk := set (set w.disk (.trash i) (w.disk (.at p))) (.at p) none }
    | _, _ => w
  | .settled i => { w with trash := set w.trash i ((w.trash i).map fun _ => none) }
  | .mark i p => { w with trash := set w.trash i (some (some p)) }
  | .moveOut i p => match w.disk (.trash i) with
    | some d => { w with disk := set (set w.disk (.trash i) none) (.at p) (some d) }
    | none => w
  | .adopt i p => { w with live := set w.live p true, trash := set w.trash i none }
  | .create p => { w with live := set w.live p true }
  | .write p d => { w with disk := set w.disk (.at p) (some d) }
  | .erase i => { w with disk := set w.disk (.trash i) none }
  | .forget i => { w with trash := set w.trash i none }

def run (w : World) (ss : List Step) : World := ss.foldl Step.run w

/-! ## What the daemon does -/

/-- `make_way`: whatever may still be at `p` goes to the trash. `ids` are the entries. -/
def makeWay (ids : List Id) (w : World) (p : Place) : List Step :=
  ids.flatMap fun i => if w.trash i = some (some p) then [.moveIn i, .settled i] else []

/-- `delete`, `take_removed`, and what a restored database or a snapshot replaces. -/
def delete (ids : List Id) (w : World) (p : Place) (i : Id) (new : Bool) : List Step :=
  if w.live p then makeWay ids w p ++ [.delete p i new, .moveIn i, .settled i] else []

def create (ids : List Id) (w : World) (p : Place) : List Step :=
  if w.live p then [] else makeWay ids w p ++ [.create p]

/-- `restore`. If it can't go on, the entry stays marked, or `makeWay` undoes it. -/
def restore (ids : List Id) (w : World) (i : Id) (p : Place) : List Step :=
  if w.live p ∨ w.trash i = none then []
  else makeWay ids w p ++ [.moveIn i, .settled i, .mark i p, .moveOut i p, .adopt i p]

def purge (w : World) (i : Id) : List Step :=
  if w.trash i = none then [] else [.moveIn i, .settled i, .erase i, .forget i]

/-- `backup::roll_back`: the data that a database had before comes back in place of
what it has. -/
def rollBack (i : Id) (p : Place) : List Step := [.mark i p, .moveOut i p, .adopt i p]

def recover (ids : List Id) (w : World) : List Step :=
  ids.flatMap fun i => if (w.trash i).any (·.isSome) then [.moveIn i, .settled i] else []

/-! ## Whose data is whose -/

/-- Something that has data: what is live, or an entry of the trash. -/
inductive Owner
  | live (p : Place) | trash (i : Id)
  deriving DecidableEq, Repr

def World.Held (w : World) (p : Place) : Prop := ∃ i, w.trash i = some (some p)

open Classical in
/-- What it has. An instance only gets a volume once nothing else is held to be in its
place (`attached`). -/
noncomputable def World.view (w : World) : Owner → Option Data
  | .trash i => match w.trash i with
    | none => none
    | some none => w.disk (.trash i)
    | some (some p) => (w.disk (.trash i)).or (w.disk (.at p))
  | .live p =>
    if w.live p ∧ ¬∃ i, w.trash i = some (some p) ∧ w.disk (.trash i) = none
    then w.disk (.at p) else none

/-- What a step is meant to do to it. -/
def Step.effect (v : Owner → Option Data) : Step → Owner → Option Data
  | .delete p i _ => set (set v (.live p) none) (.trash i) (v (.live p))
  | .moveOut _ p => set v (.live p) none
  | .adopt i p => set (set v (.live p) (v (.trash i))) (.trash i) none
  | .write p d => set v (.live p) (some d)
  | .erase i => set v (.trash i) none
  | _ => v

/-- When the daemon takes it. -/
def Step.Allowed (w : World) : Step → Prop
  | .delete p i _ => w.live p = true ∧ w.trash i = none ∧ ¬w.Held p
  | .moveIn _ => True
  | .settled i => ∀ p, w.trash i = some (some p) →
    w.disk (.trash i) ≠ none ∨ w.disk (.at p) = none
  | .mark i p => w.trash i = some (some p) ∨ (w.trash i = some none ∧ ¬w.Held p ∧
    (w.disk (.trash i) ≠ none ∨ w.disk (.at p) = none))
  | .moveOut i p => w.trash i = some (some p)
  | .adopt i p => w.trash i = some (some p) ∧ w.disk (.trash i) = none
  | .create p => w.live p = false ∧ ¬w.Held p
  | .write p _ => w.live p = true ∧ ¬w.Held p
  | .erase i => w.trash i = some none
  | .forget i => w.trash i = some none ∧ w.disk (.trash i) = none

def AllAllowed (w : World) : List Step → Prop
  | [] => True
  | s :: ss => s.Allowed w ∧ AllAllowed (s.run w) ss

/-- What is always so. -/
structure Inv (w : World) : Prop where
  one : ∀ i j p, w.trash i = some (some p) → w.trash j = some (some p) → i = j
  free : ∀ p, w.live p = false → ¬w.Held p → w.disk (.at p) = none
  gone : ∀ i, w.trash i = none → w.disk (.trash i) = none
  moved : ∀ i p, w.live p = false → w.trash i = some (some p) → w.disk (.trash i) ≠ none →
    w.disk (.at p) = none

theorem empty_inv : Inv World.empty := by
  constructor <;> simp [World.empty]

theorem moveIn_run (w : World) (i : Id) : (Step.moveIn i).run w = w ∨ ∃ p d,
    w.trash i = some (some p) ∧ w.disk (.trash i) = none ∧ w.disk (.at p) = some d ∧
      (Step.moveIn i).run w =
        { w with disk := set (set w.disk (.trash i) (some d)) (.at p) none } := by
  simp only [Step.run]
  split
  · rename_i p h1 h2
    cases h : w.disk (.at p) with
    | none =>
      left
      have : set (set w.disk (.trash i) none) (.at p) none = w.disk := by
        funext x; simp only [set]; split
        · simp_all
        · split <;> simp_all
      rw [this]
    | some d => exact .inr ⟨p, d, h1, h2, h, rfl⟩
  · exact .inl rfl

theorem view_trash (w : World) (i : Id) : w.view (.trash i) = match w.trash i with
    | none => none
    | some none => w.disk (.trash i)
    | some (some p) => (w.disk (.trash i)).or (w.disk (.at p)) := rfl

theorem view_live_some {w : World} {p : Place} (h : w.live p = true)
    (h' : ∀ i, w.trash i = some (some p) → w.disk (.trash i) ≠ none) :
    w.view (.live p) = w.disk (.at p) := by
  simp only [World.view]; rw [ite_eq_left]; exact ⟨h, fun ⟨i, a, b⟩ => h' i a b⟩

theorem view_live_dead {w : World} {p : Place} (h : w.live p = false) :
    w.view (.live p) = none := by simp [World.view, h]

theorem view_live_held {w : World} {p : Place} {i : Id} (h : w.trash i = some (some p))
    (h' : w.disk (.trash i) = none) : w.view (.live p) = none := by
  simp only [World.view]; rw [ite_eq_right]; exact fun ⟨_, k⟩ => k ⟨i, h, h'⟩

/-- The three ways it can be with what is live. -/
theorem live_cases (w : World) (p : Place) :
    (w.live p = false ∧ w.view (.live p) = none) ∨
    (∃ i, w.trash i = some (some p) ∧ w.disk (.trash i) = none ∧ w.view (.live p) = none) ∨
    (w.live p = true ∧ (∀ i, w.trash i = some (some p) → w.disk (.trash i) ≠ none) ∧
      w.view (.live p) = w.disk (.at p)) := by
  cases h : w.live p with
  | false => exact .inl ⟨rfl, view_live_dead h⟩
  | true =>
    by_cases h' : ∃ i, w.trash i = some (some p) ∧ w.disk (.trash i) = none
    · obtain ⟨i, a, b⟩ := h'; exact .inr (.inl ⟨i, a, b, view_live_held a b⟩)
    · have h' : ∀ i, w.trash i = some (some p) → w.disk (.trash i) ≠ none :=
        fun i a b => h' ⟨i, a, b⟩
      exact .inr (.inr ⟨rfl, h', view_live_some h h'⟩)

set_option hygiene false in
/-- One case of `step_effect`: its six goals, each with what it needs. -/
local macro "each" w:term : tactic => `(tactic| (
  have hlive' := live_cases $w
  have htrash' := view_trash $w
  refine ⟨⟨?_, ?_, ?_, ?_⟩, key _ _ (fun q => ?_) (fun j => ?_)⟩
  case refine_5 =>
    have ho := hlive q
    have hw := hlive' q
    clear hlive hlive' htrash' key
    simp only [Step.run, Step.Allowed, Step.effect, World.Held, set, not_exists] at *
    grind
  case refine_6 =>
    have ho := htrash j
    have hw := htrash' j
    clear hlive' htrash htrash' key
    simp only [Step.run, Step.Allowed, Step.effect, World.Held, set, not_exists] at *
    cases hd : w.disk (.trash j) <;> split at ho <;> split at hw <;> grind
  all_goals
    clear hlive hlive' htrash htrash' key
    simp only [Step.run, Step.Allowed, World.Held, set, not_exists] at *
    grind))

/-- **Each step does what it is meant to, and nothing to what others have.** -/
theorem step_effect {w : World} (h : Inv w) {s : Step} (ha : s.Allowed w) :
    Inv (s.run w) ∧ (s.run w).view = s.effect w.view := by
  obtain ⟨h1, h2, h3, h4⟩ := h
  have hn : ∀ p, (¬w.Held p) ↔ ∀ i, w.trash i ≠ some (some p) := fun p => by simp [World.Held]
  have key : ∀ w' : World, ∀ v : Owner → Option Data,
      (∀ p, w'.view (.live p) = v (.live p)) → (∀ i, w'.view (.trash i) = v (.trash i)) →
      w'.view = v := fun w' v a b => funext fun o => by cases o <;> simp_all
  have hlive := live_cases w
  have htrash := view_trash w
  cases s with
  | delete p i new => each ((Step.delete p i new).run w)
  | moveIn i =>
    rcases moveIn_run w i with e | ⟨p, d, a, b, c, e⟩
    · rw [e]; exact ⟨⟨h1, h2, h3, h4⟩, rfl⟩
    · have hlive' := live_cases ((Step.moveIn i).run w)
      have htrash' := view_trash ((Step.moveIn i).run w)
      rw [e] at *
      have hp : w.view (.live p) = none := view_live_held a b
      refine ⟨⟨?_, ?_, ?_, ?_⟩, key _ _ (fun q => ?_) (fun j => ?_)⟩
      case refine_5 =>
        have ho := hlive q
        have hn := hlive' q
        clear hlive hlive' htrash htrash' key
        by_cases hq : q = p
        · subst hq; simp only [set, Step.effect, ↓reduceIte] at *; grind
        · simp only [set, Step.effect] at *; grind
      case refine_6 =>
        rw [htrash' j]
        simp only [Step.effect]
        rw [htrash j]
        by_cases hj : j = i
        · subst hj; simp [set, a, b, c]
        · cases hx : w.trash j with
          | none => rfl
          | some x => cases x with
            | none => simp [set, hj]
            | some q =>
              have : q ≠ p := fun e => hj (h1 j i p (e ▸ hx) a)
              simp [set, hj, this]
      all_goals
        clear hlive hlive' htrash htrash' key hp
        simp only [World.Held, set, not_exists] at *
        grind
  | settled i =>
    have same : ∀ x, w.trash i = x → set w.trash i x = w.trash := fun x e => by
      funext j; simp only [set]; split
      · rename_i k; rw [k, e]
      · rfl
    have stay : (w.trash i).map (fun _ => none) = w.trash i → Inv ((Step.settled i).run w) ∧
        ((Step.settled i).run w).view = (Step.settled i).effect w.view := fun e => by
      have : (Step.settled i).run w = w := by simp only [Step.run]; rw [e, same _ rfl]
      rw [this]; exact ⟨⟨h1, h2, h3, h4⟩, rfl⟩
    match e : w.trash i with
    | none => exact stay (by simp [e])
    | some none => exact stay (by simp [e])
    | some (some p) =>
      have hp := ha p e
      have : (Step.settled i).run w = { w with trash := set w.trash i (some none) } := by
        simp [Step.run, e]
      rw [this]
      clear stay same ha this
      each { w with trash := set w.trash i (some none) }
  | mark i p =>
    rcases ha with e | ⟨e, hh, hd⟩
    · have : (Step.mark i p).run w = w := by
        have : set w.trash i (some (some p)) = w.trash := by
          funext j; simp only [set]; split
          · rename_i k; rw [k, e]
          · rfl
        simp only [Step.run, this]
      rw [this]; exact ⟨⟨h1, h2, h3, h4⟩, rfl⟩
    · each ((Step.mark i p).run w)
  | moveOut i p =>
    cases e : w.disk (.trash i) with
    | none =>
      have : (Step.moveOut i p).run w = w := by simp [Step.run, e]
      rw [this]
      refine ⟨⟨h1, h2, h3, h4⟩, ?_⟩
      funext o; simp only [Step.effect, set]; split
      · rename_i k; rw [k]; exact view_live_held ha e
      · rfl
    | some d =>
      have : (Step.moveOut i p).run w =
          { w with disk := set (set w.disk (.trash i) none) (.at p) (some d) } := by
        simp [Step.run, e]
      rw [this]
      each { w with disk := set (set w.disk (.trash i) none) (.at p) (some d) }
  | adopt i p => each ((Step.adopt i p).run w)
  | create p => each ((Step.create p).run w)
  | write p d => each ((Step.write p d).run w)
  | erase i => each ((Step.erase i).run w)
  | forget i => each ((Step.forget i).run w)

/-! ## However it is cut short -/

def effects (v : Owner → Option Data) (ss : List Step) : Owner → Option Data := ss.foldl Step.effect v

theorem run_append (w : World) (a b : List Step) : run w (a ++ b) = run (run w a) b :=
  List.foldl_append

theorem allAllowed_append {w : World} {a b : List Step} :
    AllAllowed w (a ++ b) ↔ AllAllowed w a ∧ AllAllowed (run w a) b := by
  induction a generalizing w with
  | nil => simp [AllAllowed, run]
  | cons s ss ih => simp [AllAllowed, run, ih, and_assoc]

theorem effects_all {w : World} (h : Inv w) {ss : List Step} (ha : AllAllowed w ss) :
    Inv (run w ss) ∧ (run w ss).view = effects w.view ss := by
  induction ss generalizing w with
  | nil => exact ⟨h, rfl⟩
  | cons s ss ih =>
    obtain ⟨h', hv⟩ := step_effect h ha.1
    have := ih h' ha.2
    simp only [run, effects, List.foldl_cons] at this ⊢
    exact ⟨this.1, hv ▸ this.2⟩

theorem allAllowed_take {w : World} {ss : List Step} (h : AllAllowed w ss) (n : Nat) :
    AllAllowed w (ss.take n) := by
  rw [← List.take_append_drop n ss, allAllowed_append] at h; exact h.1

/-- All that is in the trash. -/
def Entries (ids : List Id) (w : World) : Prop := ∀ i, w.trash i ≠ none → i ∈ ids

/-- What moving entries out of the way leaves. -/
structure Same (w w' : World) : Prop where
  inv : Inv w'
  view : w'.view = w.view
  live : w'.live = w.live
  trash : ∀ i, w'.trash i = w.trash i ∨ (w.trash i ≠ none ∧ w'.trash i = some none)

theorem effects_sweep (v : Owner → Option Data) (c : Id → Bool) (ids : List Id) (n : Nat) :
    effects v ((ids.flatMap fun i => if c i then [Step.moveIn i, .settled i] else []).take n) = v := by
  have : ∀ ss : List Step, (∀ s ∈ ss, ∃ i, s = .moveIn i ∨ s = .settled i) → effects v ss = v := by
    intro ss
    induction ss with
    | nil => intro _; rfl
    | cons s ss ih =>
      intro h
      obtain ⟨i, e | e⟩ := h s (by simp) <;> subst e <;>
        exact ih fun s hs => h s (by simp [hs])
  apply this
  intro s hs
  have := List.mem_of_mem_take hs
  simp only [List.mem_flatMap] at this
  obtain ⟨i, _, hi⟩ := this
  split at hi
  · simp at hi; exact ⟨i, hi⟩
  · simp at hi

/-- Moving an entry to the trash and saying so. -/
theorem settle_one {w : World} (h : Inv w) (i : Id) :
    AllAllowed w [.moveIn i, .settled i] ∧ Same w (run w [.moveIn i, .settled i]) ∧
      (∀ p, (run w [.moveIn i, .settled i]).trash i ≠ some (some p)) ∧
      (∀ j, j ≠ i → (run w [.moveIn i, .settled i]).trash j = w.trash j) := by
  have ha : AllAllowed w [.moveIn i, .settled i] := by
    refine ⟨trivial, ?_, trivial⟩
    simp only [Step.Allowed, Step.run]
    intro p
    split
    · rename_i q h1 h2
      cases hd : w.disk (.at q) <;> simp [set, h1] <;> intro e <;> subst e <;> simp
    · rename_i h'
      intro hp
      left; intro hn; exact h' p hp hn
  obtain ⟨hi, hv⟩ := effects_all h ha
  have ht : (run w [.moveIn i, .settled i]).trash =
      set w.trash i ((w.trash i).map fun _ => none) := by
    rcases moveIn_run w i with e | ⟨p, d, _, _, _, e⟩ <;>
      simp only [run, List.foldl_cons, List.foldl_nil, e] <;> rfl
  refine ⟨ha, ⟨hi, hv, ?_, ?_⟩, ?_, ?_⟩
  · rcases moveIn_run w i with e | ⟨p, d, _, _, _, e⟩ <;>
      simp only [run, List.foldl_cons, List.foldl_nil, e] <;> rfl
  · intro j; rw [ht]; simp only [set]; split
    · rename_i e; subst e; cases w.trash j <;> simp
    · exact .inl rfl
  · intro p; rw [ht]; simp only [set_same]; cases w.trash i <;> simp
  · intro j hj; rw [ht, set_ne hj]

theorem Same.trans {a b c : World} (h : Same a b) (h' : Same b c) : Same a c where
  inv := h'.inv
  view := h'.view.trans h.view
  live := h'.live.trans h.live
  trash i := by
    rcases h.trash i with e | ⟨n, e⟩ <;> rcases h'.trash i with e' | ⟨n', e'⟩ <;>
      simp_all

/-- Moving some of the entries, each at most once. -/
theorem sweep {w : World} (h : Inv w) (ids : List Id) (c : Id → Bool) :
    let ss := ids.flatMap fun i => if c i then [Step.moveIn i, .settled i] else []
    AllAllowed w ss ∧ Same w (run w ss) ∧
      (∀ i ∈ ids, c i = true → ∀ p, (run w ss).trash i ≠ some (some p)) ∧
      (∀ i, c i = false → (run w ss).trash i = w.trash i) := by
  induction ids generalizing w with
  | nil => exact ⟨trivial, ⟨h, rfl, rfl, fun _ => .inl rfl⟩, by simp, fun _ _ => rfl⟩
  | cons i ids ih =>
    simp only [List.flatMap_cons]
    cases hc : c i with
    | false =>
      obtain ⟨a, b, d, e⟩ := ih h
      refine ⟨a, b, ?_, e⟩
      intro j hj hcj
      rcases List.mem_cons.1 hj with rfl | hj
      · simp [hc] at hcj
      · exact d j hj hcj
    | true =>
      obtain ⟨a, b, d, e⟩ := settle_one h i
      obtain ⟨a', b', d', e'⟩ := ih b.inv
      simp only [↓reduceIte, allAllowed_append, run_append]
      refine ⟨⟨a, a'⟩, b.trans b', ?_, ?_⟩
      · intro j hj hcj p hp
        rcases b'.trash j with k | ⟨_, k⟩
        · rcases List.mem_cons.1 hj with rfl | hj
          · exact d p (k ▸ hp)
          · exact d' j hj hcj p hp
        · rw [k] at hp; simp at hp
      · intro j hj
        rw [e' j hj, e j]
        rintro rfl; simp [hc] at hj

theorem makeWay_spec {w : World} (h : Inv w) {ids : List Id} (hids : Entries ids w) (p : Place) :
    AllAllowed w (makeWay ids w p) ∧ Same w (run w (makeWay ids w p)) ∧
      ¬(run w (makeWay ids w p)).Held p := by
  have := sweep h ids fun i => decide (w.trash i = some (some p))
  simp only [decide_eq_true_eq] at this
  obtain ⟨a, b, c, _⟩ := this
  refine ⟨a, b, ?_⟩
  rintro ⟨i, hi⟩
  rcases b.trash i with e | ⟨_, e⟩
  · have e : w.trash i = some (some p) := e ▸ hi
    exact c i (hids i (by simp [e])) e p hi
  · have := e.symm.trans hi; simp at this

/-- **After a restart nothing is held up**: every entry has its data in the trash, what is
live has its own, and nobody has other data than before. -/
theorem recovered {w : World} (h : Inv w) {ids : List Id} (hids : Entries ids w) :
    let w' := run w (recover ids w)
    Inv w' ∧ w'.view = w.view ∧ w'.live = w.live ∧ (∀ p, ¬w'.Held p) ∧
      (∀ p, w'.live p = true → w'.view (.live p) = w'.disk (.at p)) ∧
      (∀ i, w'.view (.trash i) = w'.disk (.trash i)) := by
  have := sweep h ids fun i => (w.trash i).any (·.isSome)
  obtain ⟨_, b, c, _⟩ := this
  have hh : ∀ p, ¬(run w (recover ids w)).Held p := by
    rintro p ⟨i, hi⟩
    rcases b.trash i with e | ⟨_, e⟩
    · have e : w.trash i = some (some p) := e ▸ hi
      exact c i (hids i (by simp [e])) (by simp [e]) p hi
    · have := e.symm.trans hi; simp at this
  refine ⟨b.inv, b.view, b.live, hh, fun p hp => ?_, fun i => ?_⟩
  · exact view_live_some hp fun i hi => (hh p ⟨i, hi⟩).elim
  · rw [view_trash]
    split
    · rename_i e; exact (b.inv.gone i e).symm
    · rfl
    · rename_i p e; exact (hh p ⟨i, e⟩).elim

/-! ## Each request, cut short anywhere -/

theorem delete_allowed {w : World} (h : Inv w) {ids : List Id} (hids : Entries ids w)
    {p : Place} {i : Id} (hi : w.trash i = none) (new : Bool) :
    AllAllowed w (delete ids w p i new) := by
  unfold delete
  split
  · rename_i hl
    obtain ⟨a, b, c⟩ := makeWay_spec h hids p
    refine allAllowed_append.2 ⟨a, ?_, ?_⟩
    · refine ⟨by rw [b.live]; exact hl, ?_, c⟩
      rcases b.trash i with e | ⟨n, _⟩
      · rw [e]; exact hi
      · exact absurd hi n
    · refine (settle_one (step_effect b.inv ?_).1 i).1
      refine ⟨by rw [b.live]; exact hl, ?_, c⟩
      rcases b.trash i with e | ⟨n, _⟩
      · rw [e]; exact hi
      · exact absurd hi n
  · trivial

theorem effects_append (v : Owner → Option Data) (a b : List Step) :
    effects v (a ++ b) = effects (effects v a) b := List.foldl_append

theorem effects_makeWay (v : Owner → Option Data) (ids : List Id) (w : World) (p : Place) (n : Nat) :
    effects v ((makeWay ids w p).take n) = v := by
  have := effects_sweep v (fun i => decide (w.trash i = some (some p))) ids n
  simpa [makeWay] using this

/-- What an operation that has taken `n` steps did, if it first makes way. -/
theorem effects_cut (v : Owner → Option Data) (ids : List Id) (w : World) (p : Place)
    (ss : List Step) (n : Nat) :
    effects v ((makeWay ids w p ++ ss).take n) =
      effects v (ss.take (n - (makeWay ids w p).length)) := by
  rw [List.take_append, effects_append, effects_makeWay]

/-- **Deleting something loses nothing.** Wherever it is cut short, either nothing
happened, or the trash has what it had, all of it; nothing else changes. -/
theorem delete_safe {w : World} (h : Inv w) {ids : List Id} (hids : Entries ids w)
    {p : Place} {i : Id} (hi : w.trash i = none) (new : Bool) (n : Nat) :
    let w' := run w ((delete ids w p i new).take n)
    Inv w' ∧ (w'.view = w.view ∨
      w'.view = set (set w.view (.live p) none) (.trash i) (w.view (.live p))) := by
  have ha := allAllowed_take (delete_allowed h hids (p := p) hi new) n
  obtain ⟨a, b⟩ := effects_all h ha
  refine ⟨a, ?_⟩
  rw [b]
  unfold delete
  split
  · rw [effects_cut]
    generalize n - _ = m
    match m with
    | 0 => exact .inl rfl
    | 1 | 2 | _ + 3 => exact .inr (by simp [effects, Step.effect])
  · exact .inl (by simp [effects])

/-- **What is new is empty**, whatever was at its place before. -/
theorem create_safe {w : World} (h : Inv w) {ids : List Id} (hids : Entries ids w)
    (p : Place) (n : Nat) :
    let w' := run w ((create ids w p).take n)
    Inv w' ∧ w'.view = w.view ∧ (w.live p = false → w'.view (.live p) = none) ∧
      (w.live p = false → w'.live p = true → w'.disk (.at p) = none ∧ ¬w'.Held p) := by
  have ha : AllAllowed w (create ids w p) := by
    unfold create
    split
    · trivial
    · rename_i hl
      obtain ⟨a, b, c⟩ := makeWay_spec h hids p
      exact allAllowed_append.2 ⟨a, ⟨by rw [b.live]; simpa using hl, c⟩, trivial⟩
  obtain ⟨a, b⟩ := effects_all h (allAllowed_take ha n)
  have hv : (run w ((create ids w p).take n)).view = w.view := by
    rw [b]; unfold create
    split
    · simp [effects]
    · rw [effects_cut]; generalize n - _ = m
      match m with
      | 0 => rfl
      | _ + 1 => simp [effects, Step.effect]
  refine ⟨a, hv, fun hl => by rw [hv, view_live_dead hl], fun hl hl' => ?_⟩
  have hw := makeWay_spec h hids p
  unfold create at hl' ⊢
  simp only [hl, Bool.false_eq_true, ↓reduceIte] at hl' ⊢
  by_cases hn : n ≤ (makeWay ids w p).length
  · exfalso
    have hs : (run w ((makeWay ids w p ++ [Step.create p]).take n)).live = w.live := by
      rw [List.take_append_of_le_length hn]
      have : ∀ (ss : List Step) (w : World), (∀ s ∈ ss, ∃ i, s = .moveIn i ∨ s = .settled i) →
          (run w ss).live = w.live := by
        intro ss
        induction ss with
        | nil => intro _ _; rfl
        | cons s ss ih =>
          intro w hs
          have := ih (s.run w) fun s h => hs s (by simp [h])
          simp only [run, List.foldl_cons] at this ⊢
          rw [this]
          obtain ⟨i, e | e⟩ := hs s (by simp) <;> subst e
          · rcases moveIn_run w i with e | ⟨_, _, _, _, _, e⟩ <;> rw [e]
          · rfl
      apply this
      intro s hs
      have := List.mem_of_mem_take hs
      simp only [makeWay, List.mem_flatMap] at this
      obtain ⟨i, _, hi⟩ := this
      split at hi
      · simp at hi; exact ⟨i, hi⟩
      · simp at hi
    rw [hs, hl] at hl'; cases hl'
  · rw [List.take_of_length_le (by simp; omega), run_append]
    obtain ⟨_, b, c⟩ := hw
    exact ⟨b.inv.free p (by rw [b.live]; exact hl) c, c⟩

/-- The steps of bringing an entry back to a place that nothing else is held to be in. -/
theorem back_allowed {w : World} {i : Id} {p : Place}
    (ht : w.trash i = some none ∨ w.trash i = some (some p))
    (hd : w.trash i = some none → w.disk (.trash i) ≠ none ∨ w.disk (.at p) = none)
    (hh : ∀ j, j ≠ i → w.trash j ≠ some (some p)) :
    AllAllowed w [.mark i p, .moveOut i p, .adopt i p] := by
  refine ⟨?_, ?_, ⟨?_, ?_⟩, trivial⟩
  · rcases ht with e | e
    · refine .inr ⟨e, ?_, hd e⟩
      rintro ⟨j, hj⟩
      by_cases k : j = i
      · subst k; rw [e] at hj; simp at hj
      · exact hh j k hj
    · exact .inl e
  · simp [Step.Allowed, Step.run]
  · simp only [Step.run]; split <;> simp
  · simp only [Step.run]; split
    · simp [set]
    · assumption

theorem restore_allowed {w : World} (h : Inv w) {ids : List Id} (hids : Entries ids w)
    (i : Id) (p : Place) : AllAllowed w (restore ids w i p) := by
  unfold restore
  split
  · trivial
  · rename_i hn
    simp only [not_or, Bool.not_eq_true] at hn
    obtain ⟨a, b, c⟩ := makeWay_spec h hids p
    refine allAllowed_append.2 ⟨a, ?_⟩
    obtain ⟨a', b', c', d'⟩ := settle_one b.inv i
    have hs := b.trans b'
    refine allAllowed_append (a := [.moveIn i, .settled i]).2 ⟨a', back_allowed ?_ ?_ ?_⟩
    · rcases hs.trash i with e | ⟨_, e⟩
      · cases k : w.trash i with
        | none => exact absurd k hn.2
        | some x => cases x with
          | none => exact .inl (e.trans k)
          | some q => exact absurd (e.trans k) (c' q)
      · exact .inl e
    · intro _; right
      refine b'.inv.free p (by rw [hs.live]; exact hn.1) ?_
      rintro ⟨j, hj⟩
      by_cases k : j = i
      · subst k; exact c' p hj
      · exact c ⟨j, (d' j k) ▸ hj⟩
    · intro j k hj; exact c ⟨j, (d' j k) ▸ hj⟩

/-- **Restoring moves an entry's data to its new name, or leaves it in the trash.** -/
theorem restore_safe {w : World} (h : Inv w) {ids : List Id} (hids : Entries ids w)
    (i : Id) (p : Place) (n : Nat) :
    let w' := run w ((restore ids w i p).take n)
    Inv w' ∧ (w'.view = w.view ∨
      w'.view = set (set w.view (.live p) (w.view (.trash i))) (.trash i) none) := by
  obtain ⟨a, b⟩ := effects_all h (allAllowed_take (restore_allowed h hids i p) n)
  refine ⟨a, ?_⟩
  rw [b]
  unfold restore
  split
  · exact .inl (by simp [effects])
  · rename_i hn
    simp only [not_or, Bool.not_eq_true] at hn
    have hp : set w.view (.live p) none = w.view := by
      funext o; simp only [set]; split
      · rename_i e; rw [e, view_live_dead hn.1]
      · rfl
    rw [effects_cut]
    generalize n - _ = m
    match m with
    | 0 | 1 | 2 | 3 => exact .inl rfl
    | 4 => exact .inl (by simp [effects, Step.effect, hp])
    | _ + 5 => exact .inr (by simp [effects, Step.effect, hp])

/-- **Undoing a restore gives a database the data back that it had before.** -/
theorem rollBack_safe {w : World} (h : Inv w) {i : Id} {p : Place} (hl : w.live p = true)
    (ht : w.trash i = some none ∧ w.disk (.trash i) ≠ none ∨ w.trash i = some (some p))
    (hh : ∀ j, j ≠ i → w.trash j ≠ some (some p)) (n : Nat) :
    let w' := run w ((rollBack i p).take n)
    Inv w' ∧ w'.live = w.live ∧ (∀ o, o ≠ .live p → o ≠ .trash i → w'.view o = w.view o) ∧
      (w'.view (.trash i) = w.view (.trash i) ∨ w'.view (.live p) = w.view (.trash i)) ∧
      (3 ≤ n → w'.view (.live p) = w.view (.trash i)) := by
  have ha : AllAllowed w (rollBack i p) := back_allowed (ht.imp And.left id)
    (fun e => .inl (by rcases ht with ⟨_, k⟩ | k
                       · exact k
                       · rw [e] at k; simp at k)) hh
  obtain ⟨a, b⟩ := effects_all h (allAllowed_take ha n)
  have hlive : (run w ((rollBack i p).take n)).live = w.live := by
    have hs : set w.live p true = w.live := by
      funext q; simp only [set]; split
      · rename_i e; rw [e, hl]
      · rfl
    have hm : ∀ w : World, ((Step.moveOut i p).run w).live = w.live := by
      intro w; simp only [Step.run]; split <;> rfl
    match n with
    | 0 | 1 => rfl
    | 2 => simp only [rollBack, run, List.take, List.foldl]; rw [hm]; rfl
    | _ + 3 =>
      simp only [rollBack, run, List.take, List.take_nil, List.foldl]
      show set ((Step.moveOut i p).run _).live p true = _
      rw [hm]; exact hs
  refine ⟨a, hlive, ?_⟩
  rw [b]
  match n with
  | 0 | 1 => exact ⟨fun _ _ _ => rfl, .inl rfl, by omega⟩
  | 2 =>
    refine ⟨fun o h1 h2 => ?_, .inl ?_, by omega⟩ <;>
      simp [rollBack, effects, Step.effect, set, *]
  | _ + 3 =>
    refine ⟨fun o h1 h2 => ?_, .inr ?_, fun _ => ?_⟩ <;>
      simp [rollBack, effects, Step.effect, set, *]

/-- **Purging deletes the data of that entry**, and no other. -/
theorem purge_safe {w : World} (h : Inv w) (i : Id) (n : Nat) :
    let w' := run w ((purge w i).take n)
    Inv w' ∧ (w'.view = w.view ∨ w'.view = set w.view (.trash i) none) := by
  have ha : AllAllowed w (purge w i) := by
    unfold purge
    split
    · trivial
    · rename_i hn
      obtain ⟨a, b, c, _⟩ := settle_one h i
      have ht : (run w [.moveIn i, .settled i]).trash i = some none := by
        rcases b.trash i with e | ⟨_, e⟩
        · cases k : w.trash i with
          | none => exact absurd k hn
          | some x => cases x with
            | none => exact e.trans k
            | some q => exact absurd (e.trans k) (c q)
        · exact e
      exact allAllowed_append (a := [.moveIn i, .settled i]).2
        ⟨a, ht, ⟨ht, by simp [Step.run]⟩, trivial⟩
  obtain ⟨a, b⟩ := effects_all h (allAllowed_take ha n)
  refine ⟨a, ?_⟩
  rw [b]; unfold purge
  split
  · exact .inl (by simp [effects])
  · match n with
    | 0 | 1 | 2 => exact .inl rfl
    | 3 | _ + 4 => exact .inr (by simp [effects, Step.effect])

/-- **An instance gets a volume with the volume's own data**: whatever was deleted is out
of its place before. -/
theorem attached {w : World} (h : Inv w) {ids : List Id} (hids : Entries ids w) {p : Place}
    (hl : w.live p = true) :
    let w' := run w (makeWay ids w p)
    Inv w' ∧ w'.view = w.view ∧ w'.disk (.at p) = w.view (.live p) := by
  obtain ⟨_, b, c⟩ := makeWay_spec h hids p
  refine ⟨b.inv, b.view, ?_⟩
  rw [← b.view, view_live_some (by rw [b.live]; exact hl) fun i hi => (c ⟨i, hi⟩).elim]

end Ownlab.Trash
