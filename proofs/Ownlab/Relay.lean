/-!
# Passing bytes on

`relay` in `ownlab-net/src/relay.rs`, between two connections: of a published port, a service on the
tailnet, `exec`, a socket of a guest, and of what instances reach on the internet.
-/

namespace Ownlab.Relay

/-- One side of it: `false` or `true`, and `!s` is the other. -/
structure Side (α : Type) where
  /-- All that it has sent. -/
  sent : List α := []
  /-- What of it hasn't been read. -/
  waiting : List α := []
  /-- What of it was given to the other side. -/
  passed : List α := []
  /-- It sends nothing more. -/
  finished : Bool := false
  /-- All that it will send has been read, or reading failed. -/
  ended : Bool := false
  /-- Reading from it failed: the connection to it is lost. -/
  lost : Bool := false
  /-- Writing to it failed: it takes nothing more. -/
  refused : Bool := false

abbrev Sides (α : Type) := Bool → Side α

def set (w : Sides α) (s : Bool) (x : Side α) : Sides α := fun t => if t = s then x else w t

@[simp] theorem set_same (w : Sides α) (s : Bool) (x : Side α) : set w s x s = x := by simp [set]
@[simp] theorem set_other (w : Sides α) (s : Bool) (x : Side α) : set w s x (!s) = w (!s) := by
  simp [set]
@[simp] theorem set_other' (w : Sides α) (s : Bool) (x : Side α) : set w (!s) x s = w s := by
  simp [set]

inductive Step : Sides α → Sides α → Prop
  | send (w : Sides α) (s : Bool) (l : List α) : (w s).finished = false →
      Step w (set w s { w s with sent := (w s).sent ++ l, waiting := (w s).waiting ++ l })
  | finish (w : Sides α) (s : Bool) : Step w (set w s { w s with finished := true })
  | pass (w : Sides α) (s : Bool) (n : Nat) : (w s).ended = false → (w (!s)).refused = false →
      Step w (set w s { w s with
        waiting := (w s).waiting.drop n, passed := (w s).passed ++ (w s).waiting.take n })
  /-- Only `k` of the `n` that were read got through. -/
  | refuse (w : Sides α) (s : Bool) (n k : Nat) : (w s).ended = false → k ≤ n →
      (w (!s)).refused = false →
      Step w (set (set w s { w s with
          waiting := (w s).waiting.drop n, passed := (w s).passed ++ (w s).waiting.take k })
        (!s) { w (!s) with refused := true })
  /-- Nobody takes it, but it is read. -/
  | drop (w : Sides α) (s : Bool) (n : Nat) : (w s).ended = false → (w (!s)).refused = true →
      Step w (set w s { w s with waiting := (w s).waiting.drop n })
  | eof (w : Sides α) (s : Bool) : (w s).finished = true → (w s).waiting = [] →
      Step w (set w s { w s with ended := true })
  | lose (w : Sides α) (s : Bool) : Step w (set w s { w s with ended := true, lost := true })

inductive Reachable : Sides α → Prop
  | start : Reachable fun _ => {}
  | step {w v : Sides α} : Reachable w → Step w v → Reachable v

/-- When `relay` may return: both are done, or one is, and can't be written to either. -/
def MayClose (w : Sides α) : Prop :=
  (∀ s, (w s).ended = true) ∨ ∃ s, (w s).ended = true ∧ ((w s).lost = true ∨ (w s).refused = true)

structure Good (w : Sides α) (s : Bool) : Prop where
  front : (w s).passed <+: (w s).sent
  all : (w (!s)).refused = false → (w s).passed ++ (w s).waiting = (w s).sent
  ended : (w s).ended = true → (w s).lost = true ∨ (w s).finished = true ∧ (w s).waiting = []

theorem good {w : Sides α} (h : Reachable w) (s : Bool) : Good w s := by
  induction h with
  | start => exact ⟨List.prefix_rfl, fun _ => rfl, by simp⟩
  | @step w v _ st g =>
    have whole : ∀ n, (w (!s)).refused = false →
        (w s).passed ++ (w s).waiting.take n <+: (w s).sent := fun n hr =>
      ⟨(w s).waiting.drop n, by rw [List.append_assoc, List.take_append_drop]; exact g.all hr⟩
    have side : ∀ t, t = s ∨ t = !s := fun t => by cases t <;> cases s <;> simp
    cases st with
    | send t l hf =>
      rcases side t with rfl | rfl
      · refine ⟨by simpa using g.front.trans (List.prefix_append _ _), fun h => ?_, fun h => ?_⟩
        · simp only [set_other] at h; simp only [set_same, ← g.all h, List.append_assoc]
        · simp only [set_same] at h ⊢
          exact (g.ended h).imp id fun k => by rw [hf] at k; cases k.1
      · exact ⟨by simpa using g.front, by simpa using g.all, by simpa using g.ended⟩
    | finish t =>
      rcases side t with rfl | rfl
      · exact ⟨by simpa using g.front, by simpa using g.all, fun h => by
          simp only [set_same] at h ⊢; exact (g.ended h).imp id fun k => ⟨trivial, k.2⟩⟩
      · exact ⟨by simpa using g.front, by simpa using g.all, by simpa using g.ended⟩
    | pass t n he hr =>
      rcases side t with rfl | rfl
      · refine ⟨by simpa using whole n hr, fun h => ?_, fun h => ?_⟩
        · simp only [set_same, List.append_assoc, List.take_append_drop]; exact g.all hr
        · simp only [set_same] at h; rw [he] at h; cases h
      · exact ⟨by simpa using g.front, by simpa using g.all, by simpa using g.ended⟩
    | refuse t n k he hk hr =>
      rcases side t with rfl | rfl
      · refine ⟨by simpa using whole k hr, fun h => ?_, fun h => ?_⟩
        · simp at h
        · simp only [set_other', set_same] at h; rw [he] at h; cases h
      · refine ⟨?_, fun h => ?_, fun h => ?_⟩
        · simpa [set] using g.front
        · simpa [set] using g.all (by simpa [set] using h)
        · simpa [set] using g.ended (by simpa [set] using h)
    | drop t n he hr =>
      rcases side t with rfl | rfl
      · refine ⟨by simpa using g.front, fun h => ?_, fun h => ?_⟩
        · simp only [set_other] at h; rw [hr] at h; cases h
        · simp only [set_same] at h; rw [he] at h; cases h
      · exact ⟨by simpa using g.front, by simpa using g.all, by simpa using g.ended⟩
    | eof t hf hw =>
      rcases side t with rfl | rfl
      · exact ⟨by simpa using g.front, by simpa using g.all, fun _ => by
          simp only [set_same]; exact .inr ⟨hf, hw⟩⟩
      · exact ⟨by simpa using g.front, by simpa using g.all, by simpa using g.ended⟩
    | lose t =>
      rcases side t with rfl | rfl
      · exact ⟨by simpa using g.front, by simpa using g.all, fun _ => by simp⟩
      · exact ⟨by simpa using g.front, by simpa using g.all, by simpa using g.ended⟩

/-- **Nothing is made up, mixed up or left out in between**: what a side gets is the beginning of
what the other sent. -/
theorem in_order {w : Sides α} (h : Reachable w) (s : Bool) : (w s).passed <+: (w s).sent :=
  (good h s).front

/-- **Whoever can still be reached gets all that the other side sent**, also if that one took nothing
more itself. The connection to the other may be lost, which leaves out what didn't arrive. -/
theorem heard_out {w : Sides α} (h : Reachable w) (hc : MayClose w) {s : Bool}
    (hl : (w s).lost = false) (hl' : (w (!s)).lost = false) (hr : (w (!s)).refused = false) :
    (w s).passed = (w s).sent := by
  have g := good h s
  have he : (w s).ended = true := by
    rcases hc with hc | ⟨t, ht, hg⟩
    · exact hc s
    · by_cases e : t = s
      · exact e ▸ ht
      · obtain rfl : t = !s := by cases t <;> cases s <;> simp_all
        rw [hl', hr] at hg; simp at hg
  rcases g.ended he with k | ⟨_, k⟩
  · rw [hl] at k; cases k
  · have := g.all hr
    rwa [k, List.append_nil] at this

end Ownlab.Relay
