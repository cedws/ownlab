/-!
# Where a container's volumes are mounted

`ownlab-guest/src/mounts.rs`. A volume that is mounted in the wrong place, or that something
else is mounted over, isn't where the workload writes to, and what it writes is lost.
-/

namespace Ownlab.Mountpoints

/-- A path in the container's root, without what is empty, `.`, or `..`. -/
abbrev Path := List String

/-- The links in the image: where each leads, and whether from the root. -/
abbrev Links := Path → Option (Bool × List String)

/-- `resolve`: where a path leads, following at most `n` links, never out of the root. -/
def resolve (links : Links) : Nat → Path → List String → Option Path
  | _, out, [] => some out
  | n, out, c :: rest =>
    if c = "" ∨ c = "." then resolve links n out rest
    else if c = ".." then resolve links n out.dropLast rest
    else match links (out ++ [c]) with
      | none => resolve links n (out ++ [c]) rest
      | some (abs, to) =>
        match n with
        | 0 => none
        | n + 1 => resolve links n (if abs then [] else out) (to ++ rest)
termination_by n _ todo => (n, todo.length)

/-- No part of the way there is a link. -/
def Plain (links : Links) (p : Path) : Prop := ∀ q, q <+: p → q ≠ [] → links q = none

theorem Plain.dropLast {links : Links} {p : Path} (h : Plain links p) : Plain links p.dropLast :=
  fun q hq => h q (hq.trans (List.dropLast_prefix p))

theorem Plain.add {links : Links} {p : Path} {c : String} (h : Plain links p)
    (hc : links (p ++ [c]) = none) : Plain links (p ++ [c]) := by
  intro q hq hn
  rcases List.prefix_concat_iff.1 hq with rfl | hq
  · exact hc
  · exact h q hq hn

/-- **A volume is mounted where its path leads in the container**: nothing on the way is a
link that the kernel would follow from elsewhere. -/
theorem resolve_plain {links : Links} {n : Nat} {out : Path} {todo : List String} {p : Path}
    (ho : Plain links out) (h : resolve links n out todo = some p) : Plain links p := by
  fun_induction resolve links n out todo with
  | case1 => cases h; exact ho
  | case2 _ _ _ _ _ ih => exact ih ho h
  | case3 _ _ _ _ ih => exact ih ho.dropLast h
  | case4 _ _ _ _ _ _ hl ih => exact ih (ho.add hl) h
  | case5 => cases h
  | case6 _ _ _ _ _ _ _ _ _ ih =>
    refine ih ?_ h
    split
    · intro q hq hn; exact absurd (List.prefix_nil.1 hq) hn
    · exact ho

/-- `places`: which mounts go where, in the order they are made. -/
def places (links : Links) (paths : List (List String)) : Option (List (Nat × Path)) := do
  let to ← paths.mapM (resolve links 40 [])
  if [] ∈ to ∨ ¬to.Nodup then none
  else some (((List.range to.length).zip to).mergeSort fun a b => a.2.length ≤ b.2.length)

/-- **No volume is hidden**: none is mounted over an earlier one, or over a directory that an
earlier one is in, in whatever order they were asked for. -/
theorem none_hidden {links : Links} {paths : List (List String)} {l : List (Nat × Path)}
    (h : places links paths = some l) : l.Pairwise fun a b => ¬b.2 <+: a.2 := by
  simp only [places, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
  obtain ⟨to, _, h⟩ := h
  split at h
  · cases h
  · rename_i hn
    simp only [not_or, Decidable.not_not] at hn
    injection h with h; subst h
    have hs := List.pairwise_mergeSort (le := fun a b : Nat × Path => decide (a.2.length ≤ b.2.length))
      (by intro a b c; simp only [decide_eq_true_eq]; omega)
      (by intro a b; simp only [Bool.or_eq_true, decide_eq_true_eq]; omega)
      ((List.range to.length).zip to)
    have hd : (((List.range to.length).zip to).mergeSort fun a b => a.2.length ≤ b.2.length).Pairwise
        fun a b => a.2 ≠ b.2 := by
      refine (List.mergeSort_perm _ _).symm.pairwise ?_ (fun h => Ne.symm h)
      have : (((List.range to.length).zip to).map (·.2)).Nodup := by
        rw [List.map_snd_zip (by simp)]; exact hn.2
      exact List.pairwise_map.1 this
    refine (hs.and hd).imp fun {a b} ⟨hl, hne⟩ hp => hne ?_
    simp only [decide_eq_true_eq] at hl
    exact (hp.eq_of_length (Nat.le_antisymm hp.length_le hl)).symm

theorem mapM_spec {α β : Type} {f : α → Option β} {l : List α} {r : List β} (h : l.mapM f = some r) :
    r.length = l.length ∧ ∀ y ∈ r, ∃ x ∈ l, f x = some y := by
  induction l generalizing r with
  | nil => simp at h; subst h; simp
  | cons a l ih =>
    simp only [List.mapM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff, Option.pure_def,
      Option.some.injEq] at h
    obtain ⟨b, hb, t, ht, rfl⟩ := h
    obtain ⟨e, all⟩ := ih ht
    refine ⟨by simp [e], fun y hy => ?_⟩
    rcases List.mem_cons.1 hy with rfl | hy
    · exact ⟨a, List.mem_cons_self, hb⟩
    · obtain ⟨x, hx, e⟩ := all y hy
      exact ⟨x, List.mem_cons_of_mem _ hx, e⟩

/-- **Every volume is mounted**, where its path leads, and none over the whole root. -/
theorem all_mounted {links : Links} {paths : List (List String)} {l : List (Nat × Path)}
    (h : places links paths = some l) :
    l.length = paths.length ∧ ∀ m ∈ l, m.2 ≠ [] ∧ ∃ p ∈ paths, resolve links 40 [] p = some m.2 := by
  simp only [places, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
  obtain ⟨to, ht, h⟩ := h
  obtain ⟨hlen, all⟩ := mapM_spec ht
  split at h
  · cases h
  · rename_i hn
    simp only [not_or] at hn
    injection h with h; subst h
    refine ⟨by simp [hlen], fun m hm => ?_⟩
    have hm := (List.of_mem_zip (List.mem_mergeSort.1 hm)).2
    exact ⟨fun e => hn.1 (e ▸ hm), all _ hm⟩

end Ownlab.Mountpoints
