import Ownlab.SignIn

/-!
# Renewing access, in several processes

`Remote` in `ownlab-client/src/remote.rs`: the CLI, and MCP servers that agents run, share
one sign-in, whose tokens are in a file. Whoever renews them holds a lock. The daemon is
that of `SignIn`.
-/

namespace Ownlab.Renewal

open SignIn (State Grant Access Token cli live)

structure World where
  daemon : State
  /-- The sign-in's grant. -/
  grant : Nat
  /-- What the file has: a refresh token, an access token, and when that expires. -/
  refresh : Nat
  access : Nat
  expires : Nat
  /-- The access token each process has, if any. -/
  held : Nat → Option Nat

/-- `Host::is_fresh`. -/
def World.fresh (w : World) : Bool := w.daemon.now + 30 < w.expires

def hold (w : World) (i : Nat) (t : Option Nat) : World :=
  { w with held := fun j => if j = i then t else w.held j }

/-- The daemon is asked for new tokens. If its answer gets lost, or whoever asked is
stopped before it is saved, only the daemon knows of them. -/
def ask (w : World) (lost : Bool) : World × Bool :=
  match SignIn.refresh w.daemon cli (.refresh w.grant w.refresh) with
  | (s, some (a, .refresh _ n)) =>
    if lost then ({ w with daemon := s }, false)
    else ({ w with daemon := s, refresh := n, access := a, expires := s.now + SignIn.accessTtl }, true)
  | (s, _) => ({ w with daemon := s }, false)

/-- `renew`: whether process `i` has another token now, and whether it is a new one. -/
def renew (w : World) (i : Nat) (lost : Bool) : World × Bool × Bool :=
  if w.held i = some w.access ∨ w.fresh = false then
    match ask w lost with
    | (w, true) => (hold w i (some w.access), true, true)
    | (w, false) => (w, false, true)
  else (hold w i (some w.access), true, false)

/-- The daemon is asked for something, with the token that process `i` has. -/
def use (w : World) (i : Nat) : World × Bool :=
  match w.held i with
  | none => (w, false)
  | some t =>
    let (s, scope) := SignIn.use w.daemon (.one t) false
    ({ w with daemon := s }, scope.isSome)

/-- `send`: with the token it has, and then with others, until one is new. Two are enough:
the second is what the file has. -/
def again (w : World) (i : Nat) (lost : Bool) : Nat → World × Bool
  | 0 => (w, false)
  | n + 1 => match renew w i lost with
    | (w, false, _) => (w, false)
    | (w, true, new) => match use w i with
      | (w, true) => (w, true)
      | (w, false) => if new then (w, false) else again w i lost n

def request (w : World) (i : Nat) (lost : Bool) : World × Bool :=
  match use w i with
  | (w, true) => (w, true)
  | (w, false) => again w i lost 2

/-- The daemon restarts, and forgets access tokens. -/
def restart (w : World) : World := { w with daemon := { w.daemon with access := [] } }

def later (w : World) (t : Nat) : World :=
  { w with daemon := { w.daemon with now := w.daemon.now + t } }

/-! ## What always holds -/

/-- The file's refresh token works: it is the grant's, or the one before while nobody has
used what came with the next. -/
structure Good (w : World) (g : Grant) : Prop where
  there : g ∈ w.daemon.grants
  id : g.id = w.grant
  client : g.approval.client = cli
  only : ∀ h ∈ w.daemon.grants, h.id = w.grant → h = g
  works : g.refresh = w.refresh ∨ g.previous = some w.refresh
  /-- Whoever has a token that came with the last refresh token has that, too. -/
  known : ∀ a ∈ w.daemon.access, a.unseen = some g.refresh → (a.token = w.access ∨ ∃ i, w.held i = some a.token) →
    g.refresh = w.refresh
  held : ∀ i t, w.held i = some t → t < w.daemon.next
  saved : w.access < w.daemon.next
  unseen : ∀ a ∈ w.daemon.access, ∀ n, a.unseen = some n → n < w.daemon.next

theorem refresh_spec {w : World} {g : Grant} (h : Good w g) (hl : live w.daemon g = true) :
    let s := w.daemon
    let g' : Grant := { g with refresh := s.next, previous := some w.refresh, lastUsed := s.now }
    ∃ rest : List Access, (∀ a ∈ rest, a ∈ s.access) ∧
      SignIn.refresh s cli (.refresh w.grant w.refresh) =
        ({ s with
            grants := g'.replace s.grants
            access := ⟨s.next + 1, g.id, false, g.approval.scope, s.now + SignIn.accessTtl,
              some s.next⟩ :: rest
            next := s.next + 2 }, some (s.next + 1, .refresh g.id s.next)) := by
  intro s g'
  have hf : s.grants.find? (fun g => live s g && g.approval.client == cli && g.id == w.grant)
      = some g := by
    cases hc : s.grants.find? (fun g => live s g && g.approval.client == cli && g.id == w.grant) with
    | none =>
      have := List.find?_eq_none.mp hc g h.there
      simp [hl, h.client, h.id, s] at this
    | some x =>
      have h1 := List.find?_some hc
      simp only [Bool.and_eq_true, beq_iff_eq] at h1
      rw [h.only x (List.mem_of_find?_eq_some hc) h1.2]
  have hm : g.refresh = w.refresh ∨ g.previous = some w.refresh := h.works
  refine ⟨(if g.refresh = w.refresh then s.access else s.access.filter (·.grant != g.id)).filter
    (s.now < ·.expires), ?_, ?_⟩
  · intro a ha
    have := (List.mem_filter.mp ha).1
    split at this
    · exact this
    · exact (List.mem_filter.mp this).1
  · simp only [SignIn.refresh, s] at hf ⊢
    rw [hf]
    simp only [hm, ite_true, SignIn.newAccess, h.client]
    simp [g', s]

theorem replaced {gs : List Grant} {g g' : Grant} (hg : g ∈ gs) (hid : g'.id = g.id) :
    g' ∈ g'.replace gs ∧ ∀ h ∈ g'.replace gs, h.id = g.id → h = g' := by
  constructor
  · exact List.mem_map.mpr ⟨g, hg, by simp [hid]⟩
  · intro h hh he
    obtain ⟨x, -, rfl⟩ := List.mem_map.mp hh
    by_cases hx : x.id = g'.id
    · simp [hx]
    · simp only [hx, ite_false] at he
      exact absurd (he.trans hid.symm) hx

/-- After asking, whether or not the answer arrives, the file still has what works. -/
theorem ask_good {w : World} {g : Grant} (h : Good w g) (hl : live w.daemon g = true) (lost : Bool) :
    ∃ g', Good (ask w lost).1 g' ∧ live (ask w lost).1.daemon g' = true ∧
      (ask w lost).2 = !lost ∧ (ask w lost).1.daemon.now = w.daemon.now ∧
      (ask w lost).1.held = w.held ∧
      (lost = false → (ask w lost).1.fresh = true ∧ ∃ a rest, (ask w lost).1.daemon.access = a :: rest ∧
        a.token = (ask w lost).1.access ∧ a.mcp = false ∧ w.daemon.now < a.expires) := by
  obtain ⟨rest, hr, hs⟩ := refresh_spec h hl
  have hrep := replaced (g' := { g with
    refresh := w.daemon.next, previous := some w.refresh, lastUsed := w.daemon.now }) h.there rfl
  have hold' : ∀ i t, w.held i = some t → t < w.daemon.next + 2 := fun i t ht => by
    have := h.held i t ht; omega
  have hun : ∀ a ∈ rest, ∀ n, a.unseen = some n → n < w.daemon.next := fun a ha =>
    h.unseen a (hr a ha)
  have hsv := h.saved
  refine ⟨{ g with refresh := w.daemon.next, previous := some w.refresh, lastUsed := w.daemon.now }, ?_⟩
  unfold ask
  rw [hs]
  cases lost with
  | true =>
    simp only [ite_true, Bool.not_true, true_and]
    refine ⟨⟨hrep.1, h.id, h.client, fun x hx he => hrep.2 x hx (he.trans h.id.symm), .inr rfl, ?_,
      hold', by simp only; omega, ?_⟩, by simp [live, SignIn.grantTtl], by simp⟩
    · intro a ha hu hh
      rcases List.mem_cons.mp ha with rfl | ha
      · rcases hh with hh | ⟨i, hh⟩
        · simp only at hh; omega
        · have := h.held i _ hh; simp only at this; omega
      · have := hun a ha _ hu; simp only at this; omega
    · intro a ha n hn
      rcases List.mem_cons.mp ha with rfl | ha
      · simp only [Option.some.injEq] at hn; simp only; omega
      · have := hun a ha n hn; simp only; omega
  | false =>
    simp only [Bool.false_eq_true, ite_false, Bool.not_false, true_and]
    refine ⟨⟨hrep.1, h.id, h.client, fun x hx he => hrep.2 x hx (he.trans h.id.symm), .inl rfl,
      fun _ _ _ _ => rfl, hold', by simp only; omega, ?_⟩, by simp [live, SignIn.grantTtl], ?_⟩
    · intro a ha n hn
      rcases List.mem_cons.mp ha with rfl | ha
      · simp only [Option.some.injEq] at hn; simp only; omega
      · have := hun a ha n hn; simp only; omega
    · intro _
      exact ⟨by simp [World.fresh, SignIn.accessTtl], _, _, rfl, rfl, rfl, by simp [SignIn.accessTtl]⟩

theorem hold_good {w : World} {g : Grant} (h : Good w g) (i : Nat) : Good (hold w i (some w.access)) g where
  there := h.there
  id := h.id
  client := h.client
  only := h.only
  works := h.works
  known a ha hu hh := by
    refine h.known a ha hu ?_
    rcases hh with hh | ⟨j, hh⟩
    · exact .inl hh
    · simp only [hold] at hh
      split at hh
      · exact .inl (Option.some.inj hh).symm
      · exact .inr ⟨j, hh⟩
  held j t ht := by
    simp only [hold] at ht
    split at ht
    · exact Option.some.inj ht ▸ h.saved
    · exact h.held j t ht
  saved := h.saved
  unseen := h.unseen

/-- Using a token that someone has leaves the file with what works. -/
theorem use_good {w : World} {g : Grant} (h : Good w g) (hl : live w.daemon g = true) (i : Nat) :
    ∃ g', Good (use w i).1 g' ∧ live (use w i).1.daemon g' = true := by
  unfold use
  split
  · exact ⟨g, h, hl⟩
  · rename_i t ht
    simp only [SignIn.use]
    split
    · exact ⟨g, h, hl⟩
    · rename_i a ha
      split
      rotate_left
      · exact ⟨g, h, hl⟩
      have hat : a.token = t := by simpa using List.find?_some ha
      have ham := List.mem_of_find?_eq_some ha
      let f : Grant → Grant := fun g =>
        if g.id = a.grant ∧ a.unseen = some g.refresh then { g with previous := none } else g
      have hfid : ∀ x, (f x).id = x.id := fun x => by simp only [f]; split <;> rfl
      have hfr : (f g).refresh = g.refresh := by simp only [f]; split <;> rfl
      have hacc : ∀ b ∈ w.daemon.access.map (fun b => if b.token = t then { b with unseen := none } else b),
          ∀ n, b.unseen = some n → ∃ c ∈ w.daemon.access, c.token = b.token ∧ c.unseen = some n := by
        intro b hb n hn
        obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hb
        split at hn
        · simp at hn
        · rename_i hne; simp only [hne, ite_false]; exact ⟨c, hc, rfl, hn⟩
      refine ⟨f g, ⟨List.mem_map.mpr ⟨g, h.there, rfl⟩, (hfid g).trans h.id, ?_, ?_, ?_, ?_, h.held,
        h.saved, ?_⟩, ?_⟩
      · simp only [f]; split <;> exact h.client
      · intro x hx he
        obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
        have hyid : y.id = w.grant := (hfid y).symm.trans he
        rw [h.only y hy hyid]
      · by_cases hc : g.id = a.grant ∧ a.unseen = some g.refresh
        · exact .inl (hfr.trans (h.known a ham hc.2 (.inr ⟨i, hat ▸ ht⟩)))
        · simp only [f, hc, ite_false]; exact h.works
      · intro b hb hu hh
        rw [hfr] at hu ⊢
        obtain ⟨c, hc, hct, hcu⟩ := hacc b hb _ hu
        exact h.known c hc hcu (hct ▸ hh)
      · intro b hb n hn
        obtain ⟨c, hc, -, hcu⟩ := hacc b hb n hn
        exact h.unseen c hc n hcu
      · simp only [f]; split <;> exact hl

theorem renew_good {w : World} {g : Grant} (h : Good w g) (hl : live w.daemon g = true) (i : Nat)
    (lost : Bool) : ∃ g', Good (renew w i lost).1 g' ∧ live (renew w i lost).1.daemon g' = true := by
  unfold renew
  split
  · obtain ⟨g', h', hl', hs, -⟩ := ask_good h hl lost
    cases ha : ask w lost with
    | mk v b =>
      rw [ha] at h' hl'
      cases b
      · exact ⟨g', h', hl'⟩
      · exact ⟨g', hold_good h' i, hl'⟩
  · exact ⟨g, hold_good h i, hl⟩

theorem again_good {w : World} {g : Grant} (h : Good w g) (hl : live w.daemon g = true) (i : Nat)
    (lost : Bool) (n : Nat) :
    ∃ g', Good (again w i lost n).1 g' ∧ live (again w i lost n).1.daemon g' = true := by
  induction n generalizing w g with
  | zero => exact ⟨g, h, hl⟩
  | succ n ih =>
    unfold again
    obtain ⟨g1, h1, l1⟩ := renew_good h hl i lost
    rcases hr : renew w i lost with ⟨v, ok, new⟩
    rw [hr] at h1 l1
    cases ok
    · exact ⟨g1, h1, l1⟩
    · obtain ⟨g2, h2, l2⟩ := use_good h1 l1 i
      simp only at h2 l2 ⊢
      rcases hu : use v i with ⟨u, used⟩
      rw [hu] at h2 l2
      cases used
      · simp only
        split
        · exact ⟨g2, h2, l2⟩
        · exact ih h2 l2
      · exact ⟨g2, h2, l2⟩

/-- **A sign-in isn't lost, whatever its processes do**, and also if one is stopped, or an
answer is lost, while it is renewed. -/
theorem request_good {w : World} {g : Grant} (h : Good w g) (hl : live w.daemon g = true) (i : Nat)
    (lost : Bool) :
    ∃ g', Good (request w i lost).1 g' ∧ live (request w i lost).1.daemon g' = true := by
  unfold request
  obtain ⟨g1, h1, l1⟩ := use_good h hl i
  rcases hu : use w i with ⟨v, used⟩
  rw [hu] at h1 l1
  cases used
  · exact again_good h1 l1 i lost 2
  · exact ⟨g1, h1, l1⟩

theorem restart_good {w : World} {g : Grant} (h : Good w g) : Good (restart w) g :=
  { h with known := by simp [restart], unseen := by simp [restart] }

theorem later_good {w : World} {g : Grant} (h : Good w g) (t : Nat) : Good (later w t) g := { h with }

/-- A token that the daemon just gave works. -/
theorem new_works {w : World} {g : Grant} (h : Good w g) (hl : live w.daemon g = true) (i : Nat)
    (ha : w.held i = some w.access ∨ w.fresh = false) :
    ∃ v, renew w i false = (v, true, true) ∧ (use v i).2 = true := by
  obtain ⟨g', -, -, hs, hn, -, hf⟩ := ask_good h hl false
  obtain ⟨-, a, rest, hac, hat, ham, hae⟩ := hf rfl
  unfold renew
  rw [ite_eq_left ha]
  rcases hk : ask w false with ⟨v, b⟩
  rw [hk] at hs hn hac hat
  simp only [Bool.not_false] at hs hn hac hat
  subst hs
  refine ⟨_, rfl, ?_⟩
  simp only [use, hold, ite_true, SignIn.use]
  rw [hac]
  simp [hat, ham, hn, hae]

theorem use_same (w : World) (i : Nat) : (use w i).1.held = w.held ∧ (use w i).1.access = w.access := by
  unfold use; split <;> exact ⟨rfl, rfl⟩

/-- **While the sign-in lasts, each request gets through**, whatever has become of the
tokens that the process and the file have, such as when the daemon restarted. -/
theorem request_works {w : World} {g : Grant} (h : Good w g) (hl : live w.daemon g = true) (i : Nat) :
    (request w i false).2 = true := by
  unfold request
  obtain ⟨g1, h1, l1⟩ := use_good h hl i
  rcases hu : use w i with ⟨v, used⟩
  rw [hu] at h1 l1
  cases used
  rotate_left
  · rfl
  simp only at h1 l1 ⊢
  unfold again
  by_cases ha : v.held i = some v.access ∨ v.fresh = false
  · obtain ⟨x, hx, hw⟩ := new_works h1 l1 i ha
    rw [hx]
    rcases hux : use x i with ⟨y, b⟩
    rw [hux] at hw
    simp only at hw
    subst hw
    simp only [hux]
  · -- What the file has may not work, either, but then the next one is new.
    have hr : renew v i false = (hold v i (some v.access), true, false) := by
      unfold renew; rw [ite_eq_right ha]
    rw [hr]
    obtain ⟨g2, h2, l2⟩ := use_good (hold_good h1 i) l1 i
    have hsame := use_same (hold v i (some v.access)) i
    simp only
    rcases hux : use (hold v i (some v.access)) i with ⟨y, b⟩
    rw [hux] at h2 l2 hsame
    cases b
    rotate_left
    · rfl
    simp only [Bool.false_eq_true, ite_false] at h2 l2 hsame ⊢
    unfold again
    obtain ⟨x, hx, hw⟩ := new_works h2 l2 i (.inl (by rw [hsame.1, hsame.2]; simp [hold]))
    rw [hx]
    rcases huz : use x i with ⟨z, c⟩
    rw [huz] at hw
    simp only at hw
    subst hw
    simp only [huz]

/-- What `ownlab login` saves is such a sign-in. -/
theorem issued_good {s : State} {a : SignIn.Approval} (hc : a.client = cli) (hk : a.passkey ∈ s.passkeys)
    (hf : ∀ g ∈ s.grants, g.id < s.next) :
    ∃ t g', (SignIn.issue s a).2 = some (t, .refresh s.next (s.next + 1)) ∧
      ((∀ x ∈ s.access, ∀ n, x.unseen = some n → n < s.next) →
        Good ⟨(SignIn.issue s a).1, s.next, s.next + 1, t, s.now + SignIn.accessTtl, fun _ => none⟩ g') := by
  refine ⟨s.next + 2, ⟨s.next, a, s.now, s.next + 1, none⟩, ?_, fun hu => ?_⟩
  · simp [SignIn.issue, hk, SignIn.newAccess, SignIn.endGrants]
  · simp only [SignIn.issue, hk, ite_true, SignIn.newAccess, SignIn.endGrants]
    refine ⟨by simp, rfl, hc, ?_, .inl rfl, fun _ _ _ _ => rfl, by simp, by simp, ?_⟩
    · intro h hh he
      rcases List.mem_cons.mp hh with rfl | hh
      · rfl
      · have := hf h (List.mem_filter.mp hh).1
        simp only at he; omega
    · intro x hx n hn
      rcases List.mem_cons.mp hx with rfl | hx
      · simp only [Option.some.injEq] at hn; simp only; omega
      · have := hu x (List.mem_filter.mp (List.mem_filter.mp hx).1).1 n hn
        simp only; omega

end Ownlab.Renewal
