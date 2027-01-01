/-!
# The order kernel modules are loaded in

`resolve_modules` in `ownlab-image/src/initrd.rs`. One that is loaded before what it depends on
fails to load.
-/

namespace Ownlab.Modules

/-- What has been seen, and the order so far. -/
abbrev State := List String × List String

/-- `visit`. -/
def visit (deps : String → List String) : Nat → State → String → State
  | 0, s, _ => s
  | n + 1, s, m =>
    if m ∈ s.1 then s
    else
      let s := (deps m).foldl (visit deps n) (m :: s.1, s.2)
      (s.1, s.2 ++ [m])

def order (deps : String → List String) (fuel : Nat) (wanted : List String) : List String :=
  (wanted.foldl (visit deps fuel) ([], [])).2

/-- Each comes after what it depends on, and once. -/
inductive Ordered (deps : String → List String) : List String → Prop
  | nil : Ordered deps []
  | add {l : List String} {m : String} : Ordered deps l → (∀ d ∈ deps m, d ∈ l) → m ∉ l →
      Ordered deps (l ++ [m])

/-- What holds between visits, those below `k` in rank: all that was seen is in order, but
for what is being visited. -/
structure Good (deps : String → List String) (rank : String → Nat) (k : Nat) (s : State) : Prop where
  ordered : Ordered deps s.2
  seen : ∀ m ∈ s.2, m ∈ s.1
  opened : ∀ m ∈ s.1, m ∈ s.2 ∨ k ≤ rank m

theorem visit_good {deps : String → List String} {rank : String → Nat}
    (hr : ∀ m, ∀ d ∈ deps m, rank d < rank m) (n : Nat) :
    ∀ {k : Nat} {s : State} {m : String}, Good deps rank k s → rank m < k → rank m < n →
      Good deps rank k (visit deps n s m) ∧ m ∈ (visit deps n s m).2 ∧
        (∀ x ∈ s.2, x ∈ (visit deps n s m).2) ∧
        ∀ x ∈ (visit deps n s m).1, x ∈ s.1 ∨ x ∈ (visit deps n s m).2 := by
  induction n with
  | zero => intro k s m _ _ h; omega
  | succ n ih =>
    intro k s m g hk hn
    unfold visit
    split
    · rename_i hm
      exact ⟨g, (g.opened m hm).resolve_right (by omega), fun _ h => h, fun _ h => .inl h⟩
    · rename_i hm
      have g0 : Good deps rank (rank m) (m :: s.1, s.2) :=
        ⟨g.ordered, fun x hx => List.mem_cons_of_mem _ (g.seen x hx), fun x hx => by
          rcases List.mem_cons.1 hx with rfl | hx
          · exact .inr (Nat.le_refl _)
          · exact (g.opened x hx).imp_right (by omega)⟩
      have all : ∀ (l : List String) (t : State), Good deps rank (rank m) t →
          (∀ d ∈ l, rank d < rank m) →
          Good deps rank (rank m) (l.foldl (visit deps n) t) ∧
            (∀ d ∈ l, d ∈ (l.foldl (visit deps n) t).2) ∧
            (∀ x ∈ t.2, x ∈ (l.foldl (visit deps n) t).2) ∧
            ∀ x ∈ (l.foldl (visit deps n) t).1, x ∈ t.1 ∨ x ∈ (l.foldl (visit deps n) t).2 := by
        intro l
        induction l with
        | nil => intro t g _; exact ⟨g, by simp, fun _ h => h, fun _ h => .inl h⟩
        | cons d l ihl =>
          intro t g hd
          have h1 := hd d List.mem_cons_self
          obtain ⟨a, b, c, e⟩ := ih g h1 (by omega)
          obtain ⟨a', b', c', e'⟩ := ihl _ a fun x hx => hd x (List.mem_cons_of_mem _ hx)
          refine ⟨a', fun x hx => ?_, fun x hx => c' x (c x hx), fun x hx => ?_⟩
          · rcases List.mem_cons.1 hx with rfl | hx
            · exact c' _ b
            · exact b' x hx
          · rcases e' x hx with h | h
            · exact (e x h).imp_right (c' x)
            · exact .inr h
      obtain ⟨a, b, c, e⟩ := all (deps m) _ g0 (hr m)
      have hnot : m ∉ ((deps m).foldl (visit deps n) (m :: s.1, s.2)).2 := by
        intro hx
        -- Nothing that `m` depends on leads back to it.
        have keep : ∀ (l : List String) (t : State), m ∈ t.1 → m ∉ t.2 →
            m ∈ (l.foldl (visit deps n) t).1 ∧ m ∉ (l.foldl (visit deps n) t).2 := by
          have one : ∀ (n : Nat) (t : State) (d : String), m ∈ t.1 → m ∉ t.2 →
              m ∈ (visit deps n t d).1 ∧ m ∉ (visit deps n t d).2 := by
            intro n
            induction n with
            | zero => intro t d h1 h2; exact ⟨h1, h2⟩
            | succ n ihn =>
              intro t d h1 h2
              unfold visit
              split
              · exact ⟨h1, h2⟩
              · rename_i hd
                have hne : m ≠ d := fun e => hd (e ▸ h1)
                have : ∀ (l : List String) (t : State), m ∈ t.1 → m ∉ t.2 →
                    m ∈ (l.foldl (visit deps n) t).1 ∧ m ∉ (l.foldl (visit deps n) t).2 := by
                  intro l
                  induction l with
                  | nil => intro t h1 h2; exact ⟨h1, h2⟩
                  | cons x l ihl =>
                    intro t h1 h2
                    obtain ⟨a, b⟩ := ihn t x h1 h2
                    exact ihl _ a b
                obtain ⟨a, b⟩ := this (deps d) (d :: t.1, t.2) (List.mem_cons_of_mem _ h1) h2
                exact ⟨a, by simp [b, hne]⟩
          intro l
          induction l with
          | nil => intro t h1 h2; exact ⟨h1, h2⟩
          | cons x l ihl =>
            intro t h1 h2
            obtain ⟨a, b⟩ := one n t x h1 h2
            exact ihl _ a b
        exact (keep (deps m) (m :: s.1, s.2) List.mem_cons_self fun h => hm (g.seen m h)).2 hx
      refine ⟨⟨a.ordered.add b hnot, fun x hx => ?_, fun x hx => ?_⟩, by simp,
        fun x hx => List.mem_append_left _ (c x hx), fun x hx => ?_⟩
      · rcases List.mem_append.1 hx with hx | hx
        · exact a.seen x hx
        · simp only [List.mem_singleton] at hx; subst hx
          have mono : ∀ (l : List String) (t : State), x ∈ t.1 →
              x ∈ (l.foldl (visit deps n) t).1 := by
            have one : ∀ (n : Nat) (t : State) (d : String), x ∈ t.1 → x ∈ (visit deps n t d).1 := by
              intro n
              induction n with
              | zero => intro t d h; exact h
              | succ n ihn =>
                intro t d h
                unfold visit
                split
                · exact h
                · have : ∀ (l : List String) (t : State), x ∈ t.1 →
                      x ∈ (l.foldl (visit deps n) t).1 := by
                    intro l
                    induction l with
                    | nil => intro t h; exact h
                    | cons y l ihl => intro t h; exact ihl _ (ihn t y h)
                  exact this _ _ (List.mem_cons_of_mem _ h)
            intro l
            induction l with
            | nil => intro t h; exact h
            | cons y l ihl => intro t h; exact ihl _ (one n t y h)
          exact mono _ _ List.mem_cons_self
      · rcases e x hx with h | h
        · rcases List.mem_cons.1 h with rfl | h
          · exact .inl (by simp)
          · exact (g.opened x h).imp_left fun h => List.mem_append_left _ (c x h)
        · exact .inl (List.mem_append_left _ h)
      · rcases e x hx with h | h
        · rcases List.mem_cons.1 h with rfl | h
          · exact .inr (by simp)
          · exact .inl h
        · exact .inr (List.mem_append_left _ h)

/-- **Each module is loaded after all that it depends on**, and once, and none that is wanted
is left out. Modules don't depend on each other in circles: `rank` says how deep they go. -/
theorem order_spec {deps : String → List String} {rank : String → Nat}
    (hr : ∀ m, ∀ d ∈ deps m, rank d < rank m) {fuel : Nat} (hf : ∀ m, rank m < fuel)
    (wanted : List String) :
    Ordered deps (order deps fuel wanted) ∧ ∀ m ∈ wanted, m ∈ order deps fuel wanted := by
  have all : ∀ (l : List String) (s : State), Good deps rank fuel s →
      Good deps rank fuel (l.foldl (visit deps fuel) s) ∧
        (∀ m ∈ l, m ∈ (l.foldl (visit deps fuel) s).2) ∧
        ∀ x ∈ s.2, x ∈ (l.foldl (visit deps fuel) s).2 := by
    intro l
    induction l with
    | nil => intro s g; exact ⟨g, by simp, fun _ h => h⟩
    | cons m l ih =>
      intro s g
      obtain ⟨a, b, c, _⟩ := visit_good hr fuel (m := m) g (hf m) (hf m)
      obtain ⟨a', b', c'⟩ := ih _ a
      refine ⟨a', fun x hx => ?_, fun x hx => c' x (c x hx)⟩
      rcases List.mem_cons.1 hx with rfl | hx
      · exact c' _ b
      · exact b' x hx
  obtain ⟨g, h, _⟩ := all wanted ([], []) ⟨.nil, by simp, by simp⟩
  exact ⟨g.ordered, h⟩

end Ownlab.Modules
