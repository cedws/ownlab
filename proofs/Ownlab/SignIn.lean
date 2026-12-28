import Ownlab.Web

/-!
# Signing in, and access for other clients

`ownlab-daemon/src/web/auth.rs` and `oauth.rs`: passkeys, the console's sessions, and
the grants, codes, and tokens of a small OAuth 2 server.

Secrets are numbers that are never made twice. The Rust code keeps their SHA-256
hashes; here they are kept as they are, and so is a code challenge, which is the hash
of its verifier.
-/

namespace Ownlab.SignIn

open Web (Scope Level approve)

/-- ownlab's own client; all others are for MCP. -/
def cli : String := "ownlab-cli"

def sessionTtl : Nat := 12 * 3600
def accessTtl : Nat := 3600
def grantTtl : Nat := 90 * 24 * 3600
/-- How long a client may take to notice that it renewed its tokens. -/
def race : Nat := 60
def codeTtl : Nat := 60
def deviceTtl : Nat := 600

inductive Token
  | one (n : Nat)
  /-- A refresh token: what the grant's have in common, and its own part. -/
  | refresh (grant n : Nat)
  deriving DecidableEq, Repr

/-- What someone signed in to the console agreed to. -/
structure Approval where
  client : String
  scope : Scope
  passkey : String
  deriving DecidableEq, Repr

structure Session where
  token : Nat
  passkey : String
  expires : Nat

structure Grant where
  id : Nat
  approval : Approval
  lastUsed : Nat
  refresh : Nat
  /-- The refresh token before, until the client is known to have the next. -/
  previous : Option Nat

structure Access where
  token : Nat
  grant : Nat
  mcp : Bool
  scope : Scope
  expires : Nat
  unseen : Option Nat

structure Code where
  code : Nat
  approval : Approval
  challenge : String
  redirect : String
  expires : Nat

inductive Decision
  | waiting | approved (a : Approval) | denied

structure Device where
  code : Nat
  scope : Scope
  decision : Decision
  polled : Option Nat
  expires : Nat

structure State where
  now : Nat := 0
  /-- The next secret. -/
  next : Nat := 0
  passkeys : List String := []
  sessions : List Session := []
  grants : List Grant := []
  access : List Access := []
  codes : List Code := []
  devices : List Device := []
  /-- Everything that was ever approved, which the daemon doesn't keep. -/
  approved : List Approval := []

/-! ## Passkeys and sessions -/

def State.session (s : State) (t : Nat) : Option Session :=
  (s.sessions.find? (·.token == t)).filter (s.now < ·.expires)

def newSession (s : State) (passkey : String) : State × Option Nat :=
  ({ s with
      sessions := ⟨s.next, passkey, s.now + sessionTtl⟩ :: s.sessions
      next := s.next + 1 }, some s.next)

/-- Signing in with a passkey, which the browser has shown it has. -/
def login (s : State) (passkey : String) : State × Option Nat :=
  if passkey ∈ s.passkeys then newSession s passkey else (s, none)

/-- Registering a passkey in a session, or the first one. -/
def register (s : State) (passkey : String) (session : Option Nat) : State × Bool :=
  match session with
  | some t =>
    if (s.session t).isSome then ({ s with passkeys := passkey :: s.passkeys }, true) else (s, false)
  | none =>
    if s.passkeys = [] then ((newSession { s with passkeys := [passkey] } passkey).1, true) else (s, false)

/-- End the grants that aren't to be kept, and their access tokens. -/
def endGrants (s : State) (keep : Grant → Bool) : State :=
  let gone := s.grants.filter (!keep ·)
  { s with
    grants := s.grants.filter keep
    access := s.access.filter fun a => gone.all (·.id != a.grant) }

def removePasskey (s : State) (passkey : String) : State × Bool :=
  if passkey ∈ s.passkeys ∧ s.passkeys.all (· == passkey) then (s, false)
  else
    let s := { s with
      passkeys := s.passkeys.filter (· != passkey)
      sessions := s.sessions.filter (·.passkey != passkey) }
    (endGrants s (·.approval.passkey != passkey), true)

def reset (s : State) : State :=
  endGrants { s with passkeys := [], sessions := [] } fun _ => false

def logout (s : State) (t : Nat) : State :=
  { s with sessions := s.sessions.filter (·.token != t) }

/-! ## Tokens -/

/-- Tokens for a grant, whose next refresh token is new. -/
def newAccess (s : State) (g : Grant) : State × Option (Nat × Token) :=
  let a : Access := ⟨s.next, g.id, g.approval.client != cli, g.approval.scope, s.now + accessTtl,
    some g.refresh⟩
  ({ s with access := a :: s.access.filter (s.now < ·.expires), next := s.next + 1 },
    some (s.next, .refresh g.id g.refresh))

def live (s : State) (g : Grant) : Bool := s.now < g.lastUsed + grantTtl

def issue (s : State) (a : Approval) : State × Option (Nat × Token) :=
  if a.passkey ∈ s.passkeys then
    let s := endGrants s (live s)
    let g : Grant := ⟨s.next, a, s.now, s.next + 1, none⟩
    newAccess { s with grants := g :: s.grants, next := s.next + 2 } g
  else (s, none)

def Grant.replace (g : Grant) (gs : List Grant) : List Grant :=
  gs.map fun h => if h.id = g.id then g else h

def refresh (s : State) (client : String) : Token → State × Option (Nat × Token)
  | .one _ => (s, none)
  | .refresh family n =>
    match s.grants.find? fun g => live s g && g.approval.client == client && g.id == family with
    | none => (s, none)
    | some g =>
      if g.refresh = n ∨ g.previous = some n then
        let access := if g.refresh = n then s.access else s.access.filter (·.grant != g.id)
        let g := { g with refresh := s.next, previous := some n, lastUsed := s.now }
        newAccess { s with grants := g.replace s.grants, access, next := s.next + 1 } g
      else if s.now - g.lastUsed < race then (s, none)
      else (endGrants s (·.id != g.id), none)

/-- `authenticate`: what an access token gives, to MCP or the API itself. -/
def use (s : State) (t : Token) (mcp : Bool) : State × Option Scope :=
  match t with
  | .refresh _ _ => (s, none)
  | .one n =>
    match s.access.find? (·.token == n) with
    | none => (s, none)
    | some a =>
      if s.now < a.expires ∧ a.mcp = mcp then
        ({ s with
            grants := s.grants.map fun g =>
              if g.id = a.grant ∧ a.unseen = some g.refresh then { g with previous := none } else g
            access := s.access.map fun b => if b.token = n then { b with unseen := none } else b },
          some a.scope)
      else (s, none)

/-- Whoever has a token can end the access it is for. -/
def signOut (s : State) (t : Token) : State :=
  endGrants s fun g => match t with
    | .one n => (s.access.find? (·.token == n)).all (·.grant != g.id)
    | .refresh family n => !(g.id == family && (g.refresh == n || g.previous == some n))

/-! ## What a client gets them for -/

/-- A signed-in person sends a client back with a code. -/
def authorize (s : State) (session : Nat) (client : String) (asked granted : Scope)
    (challenge redirect : String) : State × Option Nat :=
  match s.session session, approve asked granted with
  | some who, some scope =>
    let a : Approval := ⟨client, scope, who.passkey⟩
    ({ s with
        approved := a :: s.approved
        codes := ⟨s.next, a, challenge, redirect, s.now + codeTtl⟩ ::
          s.codes.filter (s.now < ·.expires)
        next := s.next + 1 }, some s.next)
  | _, _ => (s, none)

/-- Whatever comes of it, a code is gone after. -/
def redeem (s : State) (client : String) (code : Nat) (verifier redirect : String) :
    State × Option Approval :=
  ({ s with codes := s.codes.filter (·.code != code) },
    ((s.codes.find? (·.code == code)).filter fun c =>
      decide (s.now < c.expires) && c.challenge == verifier && c.redirect == redirect &&
        c.approval.client == client).map (·.approval))

/-- Someone asks for access on a device without a browser. The code it shows is not
the one it asks with, but they are made together. -/
def startDevice (s : State) (scope : Scope) : State × Nat :=
  ({ s with
      devices := ⟨s.next, scope, .waiting, none, s.now + deviceTtl⟩ ::
        s.devices.filter (s.now < ·.expires)
      next := s.next + 1 }, s.next)

/-- A signed-in person enters the code, and refuses by giving nothing. -/
def decide (s : State) (session : Nat) (code : Nat) (granted : Option Scope) : State × Bool :=
  match s.session session, s.devices.find? (·.code == code) with
  | some who, some d =>
    match d.decision with
    | .waiting =>
      if s.now < d.expires then
        let set (x : Decision) :=
          s.devices.map fun e => if e.code = code then { e with decision := x } else e
        match granted with
        | none => ({ s with devices := set .denied }, true)
        | some granted =>
          match approve d.scope granted with
          | none => (s, false)
          | some scope =>
            let a : Approval := ⟨cli, scope, who.passkey⟩
            ({ s with devices := set (.approved a), approved := a :: s.approved }, true)
      else (s, false)
    | _ => (s, false)
  | _, _ => (s, false)

inductive Poll
  | approved (a : Approval) | pending | slowDown | denied | expired

def poll (s : State) (code : Nat) : State × Poll :=
  match (s.devices.find? (·.code == code)).filter (s.now < ·.expires) with
  | none => (s, .expired)
  | some d =>
    match d.decision with
    | .waiting =>
      ({ s with devices := s.devices.map fun e =>
          if e.code = code then { e with polled := some s.now } else e },
        if d.polled.any (s.now - · < 3) then .slowDown else .pending)
    | .denied => ({ s with devices := s.devices.filter (·.code != code) }, .denied)
    | .approved a => ({ s with devices := s.devices.filter (·.code != code) }, .approved a)

/-- `POST /oauth/token` with a code. -/
def tokenByCode (s : State) (client : String) (code : Nat) (verifier redirect : String) :
    State × Option (Nat × Token) :=
  match redeem s client code verifier redirect with
  | (s, some a) => issue s a
  | (s, none) => (s, none)

/-- `POST /oauth/token` of a device. -/
def tokenByDevice (s : State) (code : Nat) : State × Option (Nat × Token) :=
  match poll s code with
  | (s, .approved a) => issue s a
  | (s, _) => (s, none)

/-- Everything that can happen. -/
inductive Reachable : State → Prop
  | start : Reachable {}
  | later {s} (t) : Reachable s → Reachable { s with now := s.now + t }
  | login {s} (k) : Reachable s → Reachable (login s k).1
  | register {s} (k t) : Reachable s → Reachable (register s k t).1
  | removePasskey {s} (k) : Reachable s → Reachable (removePasskey s k).1
  | reset {s} : Reachable s → Reachable (reset s)
  | logout {s} (t) : Reachable s → Reachable (logout s t)
  | authorize {s} (t c a g v r) : Reachable s → Reachable (authorize s t c a g v r).1
  | startDevice {s} (a) : Reachable s → Reachable (startDevice s a).1
  | decide {s} (t c g) : Reachable s → Reachable (decide s t c g).1
  | tokenByCode {s} (c n v r) : Reachable s → Reachable (tokenByCode s c n v r).1
  | tokenByDevice {s} (n) : Reachable s → Reachable (tokenByDevice s n).1
  | refresh {s} (c t) : Reachable s → Reachable (refresh s c t).1
  | use {s} (t m) : Reachable s → Reachable (use s t m).1
  | signOut {s} (t) : Reachable s → Reachable (signOut s t)

/-! ## What always holds -/

def Matches (a : Access) (g : Grant) : Prop :=
  g.id = a.grant ∧ a.scope = g.approval.scope ∧ a.mcp = (g.approval.client != cli)

structure Good (s : State) : Prop where
  access : ∀ a ∈ s.access, ∃ g ∈ s.grants, Matches a g
  passkey : ∀ g ∈ s.grants, g.approval.passkey ∈ s.passkeys
  approved : ∀ g ∈ s.grants, g.approval ∈ s.approved
  ids : (s.grants.map (·.id)).Nodup
  fresh : ∀ g ∈ s.grants, g.id < s.next
  sessions : ∀ x ∈ s.sessions, x.passkey ∈ s.passkeys
  codes : ∀ c ∈ s.codes, c.approval ∈ s.approved
  devices : ∀ d ∈ s.devices, ∀ a, d.decision = .approved a → a ∈ s.approved

theorem Good.unique {s : State} (h : Good s) {g g' : Grant} (hg : g ∈ s.grants)
    (hg' : g' ∈ s.grants) (he : g.id = g'.id) : g = g' := by
  have := h.ids
  generalize s.grants = gs at *
  induction gs with
  | nil => simp at hg
  | cons x xs ih =>
    simp only [List.map_cons, List.nodup_cons, List.mem_map, not_exists, not_and] at this
    rcases List.mem_cons.mp hg with h1 | h1 <;> rcases List.mem_cons.mp hg' with h2 | h2
    · rw [h1, h2]
    · exact absurd (h1 ▸ he.symm) (this.1 g' h2)
    · exact absurd (h2 ▸ he) (this.1 g h1)
    · exact ih h1 h2 this.2

theorem nodup_filter {gs : List Grant} (p : Grant → Bool) (h : (gs.map (·.id)).Nodup) :
    ((gs.filter p).map (·.id)).Nodup :=
  h.sublist (List.filter_sublist.map _)

/-- Ending grants ends their access tokens. -/
theorem endGrants_access {s : State} (h : Good s) (keep : Grant → Bool) :
    ∀ a ∈ (endGrants s keep).access, ∃ g ∈ (endGrants s keep).grants, Matches a g := by
  intro a ha
  simp only [endGrants, List.mem_filter, List.all_eq_true, Bool.not_eq_true', bne_iff_ne, ne_eq,
    and_imp] at ha ⊢
  obtain ⟨g, hg, hm⟩ := h.access a ha.1
  refine ⟨g, ⟨hg, ?_⟩, hm⟩
  cases hk : keep g with
  | true => rfl
  | false => exact absurd hm.1 (ha.2 g hg hk)

theorem endGrants_good {s : State} (h : Good s) (keep : Grant → Bool) : Good (endGrants s keep) :=
  ⟨endGrants_access h keep,
    fun g hg => h.passkey g (List.mem_filter.mp hg).1,
    fun g hg => h.approved g (List.mem_filter.mp hg).1,
    nodup_filter keep h.ids,
    fun g hg => h.fresh g (List.mem_filter.mp hg).1,
    h.sessions, h.codes, h.devices⟩

theorem newAccess_good {s : State} (h : Good s) {g : Grant} (hg : g ∈ s.grants) :
    Good (newAccess s g).1 := by
  refine ⟨fun a ha => ?_, h.passkey, h.approved, h.ids, fun g hg => ?_, h.sessions, h.codes, h.devices⟩
  · rcases List.mem_cons.mp ha with rfl | ha
    · exact ⟨g, hg, rfl, rfl, rfl⟩
    · exact h.access a (List.mem_filter.mp ha).1
  · have := h.fresh g hg; simp only [newAccess]; omega

theorem issue_good {s : State} (h : Good s) {a : Approval} (ha : a ∈ s.approved) :
    Good (issue s a).1 := by
  unfold issue
  split
  case isFalse => exact h
  rename_i hk
  have h' := endGrants_good h (live s)
  refine newAccess_good ?_ ?_
  case refine_2 => exact List.mem_cons_self
  refine ⟨fun x hx => ?_, fun g hg => ?_, fun g hg => ?_, ?_, fun g hg => ?_,
    h'.sessions, h'.codes, h'.devices⟩
  · obtain ⟨g, hg, hm⟩ := h'.access x hx
    exact ⟨g, List.mem_cons_of_mem _ hg, hm⟩
  · rcases List.mem_cons.mp hg with rfl | hg
    · exact hk
    · exact h'.passkey g hg
  · rcases List.mem_cons.mp hg with rfl | hg
    · exact ha
    · exact h'.approved g hg
  · refine List.nodup_cons.mpr ⟨fun hm => ?_, h'.ids⟩
    obtain ⟨g, hg, he⟩ := List.mem_map.mp hm
    have := h'.fresh g hg; simp only at he; omega
  · rcases List.mem_cons.mp hg with rfl | hg
    · show (endGrants s (live s)).next < (endGrants s (live s)).next + 2; omega
    · have := h'.fresh g hg
      show g.id < (endGrants s (live s)).next + 2; omega

/-- Changing a grant's tokens, but not what it is. -/
theorem map_good {s : State} (h : Good s) (f : Grant → Grant)
    (hf : ∀ g, (f g).id = g.id ∧ (f g).approval = g.approval) :
    Good { s with grants := s.grants.map f } := by
  refine ⟨fun a ha => ?_, fun g hg => ?_, fun g hg => ?_, ?_, fun g hg => ?_,
    h.sessions, h.codes, h.devices⟩
  · obtain ⟨g, hg, hm⟩ := h.access a ha
    exact ⟨f g, List.mem_map_of_mem hg, (hf g).1.trans hm.1, by rw [(hf g).2]; exact hm.2.1,
      by rw [(hf g).2]; exact hm.2.2⟩
  · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hg
    rw [(hf x).2]; exact h.passkey x hx
  · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hg
    rw [(hf x).2]; exact h.approved x hx
  · have : (s.grants.map f).map (·.id) = s.grants.map (·.id) := by
      rw [List.map_map]; exact List.map_congr_left fun g _ => (hf g).1
    show ((s.grants.map f).map (·.id)).Nodup
    rw [this]; exact h.ids
  · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hg
    rw [(hf x).1]; exact h.fresh x hx

theorem refresh_good {s : State} (h : Good s) (client : String) (t : Token) :
    Good (refresh s client t).1 := by
  unfold refresh
  cases t with
  | one n => exact h
  | refresh family n =>
    simp only
    split
    · exact h
    rename_i g hf
    have hg := List.mem_of_find?_eq_some hf
    split
    · have hmap := map_good h (fun x => if x.id = g.id then
          { x with refresh := s.next, previous := some n, lastUsed := s.now } else x)
        (fun x => by split <;> simp)
      have hrep : ({ g with refresh := s.next, previous := some n, lastUsed := s.now } : Grant).replace
          s.grants = s.grants.map fun x => if x.id = g.id then
            { x with refresh := s.next, previous := some n, lastUsed := s.now } else x := by
        refine List.map_congr_left fun x hx => ?_
        by_cases he : x.id = g.id
        · rw [h.unique hx hg he]
        · simp [he]
      refine newAccess_good ?_ ?_
      · rw [hrep]
        refine ⟨fun a ha => hmap.access a ?_, hmap.passkey, hmap.approved, hmap.ids,
          fun x hx => ?_, h.sessions, h.codes, h.devices⟩
        · simp only at ha
          split at ha
          · exact ha
          · exact (List.mem_filter.mp ha).1
        · have := hmap.fresh x hx
          show x.id < s.next + 1
          simp only at this; omega
      · simp only [Grant.replace, List.mem_map]
        exact ⟨g, hg, by simp⟩
    · split
      · exact h
      · exact endGrants_good h _

theorem use_good {s : State} (h : Good s) (t : Token) (mcp : Bool) : Good (use s t mcp).1 := by
  unfold use
  cases t with
  | refresh _ _ => exact h
  | one n =>
    simp only
    split
    · exact h
    rename_i a hf
    split
    · have hmap := map_good h (fun g =>
        if g.id = a.grant ∧ a.unseen = some g.refresh then { g with previous := none } else g)
        (fun g => by split <;> simp)
      refine ⟨fun b hb => ?_, hmap.passkey, hmap.approved, hmap.ids, hmap.fresh, h.sessions,
        h.codes, h.devices⟩
      obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hb
      obtain ⟨g, hg, hm⟩ := hmap.access c hc
      refine ⟨g, hg, ?_⟩
      split <;> exact hm
    · exact h

theorem session_mem {s : State} {t : Nat} {x : Session} (h : s.session t = some x) :
    x ∈ s.sessions ∧ s.now < x.expires := by
  obtain ⟨h1, h2⟩ := Option.filter_eq_some_iff.mp h
  exact ⟨List.mem_of_find?_eq_some h1, by simpa using h2⟩

/-- **Whatever happens, access is what someone approved.** -/
theorem reachable_good {s : State} (h : Reachable s) : Good s := by
  induction h with
  | start => constructor <;> simp
  | later t _ ih => exact ⟨ih.access, ih.passkey, ih.approved, ih.ids, ih.fresh, ih.sessions, ih.codes, ih.devices⟩
  | login k _ ih =>
    unfold login newSession
    split
    · rename_i hk
      refine ⟨ih.access, ih.passkey, ih.approved, ih.ids, fun g hg => ?_, fun x hx => ?_, ih.codes, ih.devices⟩
      · have := ih.fresh g hg; simp only; omega
      · rcases List.mem_cons.mp hx with rfl | hx
        · exact hk
        · exact ih.sessions x hx
    · exact ih
  | register k t _ ih =>
    unfold register newSession
    cases t with
    | some t =>
      simp only
      split
      · exact ⟨ih.access, fun g hg => by simp [ih.passkey g hg], ih.approved, ih.ids, ih.fresh,
          fun x hx => by simp [ih.sessions x hx], ih.codes, ih.devices⟩
      · exact ih
    | none =>
      simp only
      split
      · rename_i hn
        refine ⟨ih.access, fun g hg => ?_, ih.approved, ih.ids, fun g hg => ?_, fun x hx => ?_,
          ih.codes, ih.devices⟩
        · have := ih.passkey g hg; simp [hn] at this
        · have := ih.fresh g hg; simp only; omega
        · rcases List.mem_cons.mp hx with rfl | hx
          · simp
          · have := ih.sessions x hx; simp [hn] at this
      · exact ih
  | removePasskey k _ ih =>
    unfold removePasskey
    split
    · exact ih
    · let t : State := { ‹State› with
        sessions := (‹State›).sessions.filter (·.passkey != k) }
      have e := endGrants_good (s := t) ⟨ih.access, ih.passkey, ih.approved, ih.ids, ih.fresh,
        fun x hx => ih.sessions x (List.mem_filter.mp hx).1, ih.codes, ih.devices⟩
        (·.approval.passkey != k)
      refine ⟨e.access, fun g hg => ?_, e.approved, e.ids, e.fresh, fun x hx => ?_, e.codes, e.devices⟩
      · have h1 := e.passkey g hg
        have h2 := (List.mem_filter.mp hg).2
        exact List.mem_filter.mpr ⟨h1, h2⟩
      · obtain ⟨h1, h2⟩ := List.mem_filter.mp hx
        exact List.mem_filter.mpr ⟨ih.sessions x h1, h2⟩
  | @reset s _ ih =>
    have e := endGrants_good ih fun _ => false
    have hg : (reset s).grants = [] := by simp [reset, endGrants]
    refine ⟨fun a ha => e.access a ha, ?_, ?_, ?_, ?_, ?_, ih.codes, ih.devices⟩
    · simp [hg]
    · simp [hg]
    · simp [hg]
    · simp [hg]
    · simp [reset, endGrants]
  | logout t _ ih =>
    exact ⟨ih.access, ih.passkey, ih.approved, ih.ids, ih.fresh,
      fun x hx => ih.sessions x (List.mem_filter.mp hx).1, ih.codes, ih.devices⟩
  | authorize t c a g v r _ ih =>
    unfold authorize
    split
    · refine ⟨ih.access, ih.passkey, fun g hg => by simp [ih.approved g hg], ih.ids,
        fun g hg => ?_, ih.sessions, fun x hx => ?_, fun d hd a ha => by simp [ih.devices d hd a ha]⟩
      · have := ih.fresh g hg; simp only; omega
      · rcases List.mem_cons.mp hx with rfl | hx
        · simp
        · simp [ih.codes x (List.mem_filter.mp hx).1]
    · exact ih
  | startDevice a _ ih =>
    refine ⟨ih.access, ih.passkey, ih.approved, ih.ids, fun g hg => ?_, ih.sessions, ih.codes,
      fun d hd a ha => ?_⟩
    · have := ih.fresh g hg; simp only [startDevice]; omega
    · rcases List.mem_cons.mp hd with rfl | hd
      · simp at ha
      · exact ih.devices d (List.mem_filter.mp hd).1 a ha
  | decide t c g _ ih =>
    unfold decide
    split
    · split
      · split
        · split
          · refine ⟨ih.access, ih.passkey, ih.approved, ih.ids, ih.fresh, ih.sessions, ih.codes,
              fun d hd a ha => ?_⟩
            obtain ⟨e, he, rfl⟩ := List.mem_map.mp hd
            split at ha
            · simp at ha
            · exact ih.devices e he a ha
          · split
            · exact ih
            · refine ⟨ih.access, ih.passkey, fun g hg => by simp [ih.approved g hg], ih.ids, ih.fresh,
                ih.sessions, fun c hc => by simp [ih.codes c hc], fun d hd a ha => ?_⟩
              obtain ⟨e, he, rfl⟩ := List.mem_map.mp hd
              split at ha
              · simp at ha; simp [ha]
              · simp [ih.devices e he a ha]
        · exact ih
      · exact ih
    · exact ih
  | @tokenByCode s c n v r _ ih =>
    unfold tokenByCode redeem
    have e : Good { s with codes := s.codes.filter (·.code != n) } :=
      ⟨ih.access, ih.passkey, ih.approved, ih.ids, ih.fresh, ih.sessions,
        fun c hc => ih.codes c (List.mem_filter.mp hc).1, ih.devices⟩
    split
    · rename_i a heq
      simp only [Prod.mk.injEq] at heq
      obtain ⟨rfl, ha⟩ := heq
      obtain ⟨x, hx, rfl⟩ := Option.map_eq_some_iff.mp ha
      exact issue_good e (ih.codes x (List.mem_of_find?_eq_some (Option.filter_eq_some_iff.mp hx).1))
    · rename_i heq
      simp only [Prod.mk.injEq] at heq
      obtain ⟨rfl, _⟩ := heq
      exact e
  | @tokenByDevice s n _ ih =>
    have e : ∀ f : Device → Bool, Good { s with devices := s.devices.filter f } := fun f =>
      ⟨ih.access, ih.passkey, ih.approved, ih.ids, ih.fresh, ih.sessions, ih.codes,
        fun d hd => ih.devices d (List.mem_filter.mp hd).1⟩
    unfold tokenByDevice poll
    cases hf : (s.devices.find? (·.code == n)).filter (s.now < ·.expires) with
    | none => exact ih
    | some d =>
      have hd := List.mem_of_find?_eq_some (Option.filter_eq_some_iff.mp hf).1
      cases hdec : d.decision with
      | waiting =>
        have e : Good { s with devices := s.devices.map fun e =>
            if e.code = n then { e with polled := some s.now } else e } := by
          refine ⟨ih.access, ih.passkey, ih.approved, ih.ids, ih.fresh, ih.sessions, ih.codes,
            fun x hx a ha => ?_⟩
          obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
          refine ih.devices y hy a ?_
          split at ha <;> exact ha
        by_cases hp : d.polled.any (s.now - · < 3) = true <;>
          (simp only [hdec, hp, ↓reduceIte]; exact e)
      | denied => simp only [hdec]; exact e _
      | approved a => simp only [hdec]; exact issue_good (e _) (ih.devices d hd a hdec)
  | refresh c t _ ih => exact refresh_good ih c t
  | use t m _ ih => exact use_good ih t m
  | signOut t _ ih => exact endGrants_good ih _

/-! ## What follows -/

/-- **An access token gives what someone signed in to the console approved**, with a
passkey that is still registered, for as long as an hour, and to use the way that the
client is for. -/
theorem access_was_approved {s : State} (h : Reachable s) {t : Token} {mcp : Bool} {scope : Scope}
    (hu : (use s t mcp).2 = some scope) : ∃ a ∈ s.approved,
      a.scope = scope ∧ a.passkey ∈ s.passkeys ∧ (mcp = true ↔ a.client ≠ cli) := by
  unfold use at hu
  split at hu
  · simp at hu
  split at hu
  · simp at hu
  rename_i a hf
  split at hu
  case isFalse => simp at hu
  rename_i hl
  obtain rfl := Option.some.inj hu
  have good := reachable_good h
  obtain ⟨g, hg, hm⟩ := good.access a (List.mem_of_find?_eq_some hf)
  exact ⟨_, good.approved g hg, hm.2.1.symm, good.passkey g hg, by rw [← hl.2, hm.2.2]; simp⟩

/-- Only sessions approve, and only what was asked for. -/
theorem authorize_approves {s : State} (h : Reachable s) {t : Nat} {c v r : String}
    {asked granted : Scope} {n : Nat} (ha : (authorize s t c asked granted v r).2 = some n) :
    ∃ x ∈ s.sessions, x.passkey ∈ s.passkeys ∧ s.now < x.expires ∧ ∃ scope,
      (authorize s t c asked granted v r).1.approved = ⟨c, scope, x.passkey⟩ :: s.approved ∧
      ∀ need p, scope.allows need p = true → asked.allows need p = true := by
  unfold authorize at ha ⊢
  split at ha
  · rename_i x scope hx hs
    obtain ⟨h1, h2⟩ := session_mem hx
    exact ⟨x, h1, (reachable_good h).sessions x h1, h2, scope, rfl,
      fun need p hp => (Web.approve_sound hs hp).1⟩
  · simp at ha

/-- **Removing a passkey ends every session and all access it gave.** -/
theorem removed_ends {s : State} (h : Reachable s) {k : String}
    (hr : (removePasskey s k).2 = true) : let s' := (removePasskey s k).1
      k ∉ s'.passkeys ∧ (∀ x ∈ s'.sessions, x.passkey ≠ k) ∧
        (∀ g ∈ s'.grants, g.approval.passkey ≠ k) ∧ ∀ a ∈ s'.access, ∃ g ∈ s'.grants, g.id = a.grant := by
  have good := reachable_good (h.removePasskey k)
  refine ⟨?_, ?_, ?_, fun a ha => (good.access a ha).imp fun g hg => ⟨hg.1, hg.2.1⟩⟩ <;>
    (unfold removePasskey at hr ⊢; split at hr
     · simp at hr
     · rename_i hc; rw [ite_eq_right hc]; simp [endGrants])

/-- **A refresh token that is used again ends the grant**, however long ago it was
used: it was copied. -/
theorem reuse_ends {s : State} (h : Reachable s) {g : Grant} (hg : g ∈ s.grants)
    (hl : live s g = true) {n : Nat} (h1 : g.refresh ≠ n) (h2 : g.previous ≠ some n)
    (hrace : g.lastUsed + race ≤ s.now) :
    let r := refresh s g.approval.client (.refresh g.id n)
    r.2 = none ∧ (∀ g' ∈ r.1.grants, g'.id ≠ g.id) ∧ ∀ a ∈ r.1.access, a.grant ≠ g.id := by
  have good := reachable_good h
  have hf : (s.grants.find? fun x => live s x && x.approval.client == g.approval.client &&
      x.id == g.id) = some g := by
    cases hf : s.grants.find? _ with
    | none => have := List.find?_eq_none.mp hf g hg; simp [hl] at this
    | some x =>
      have := List.find?_some hf
      simp only [Bool.and_eq_true, beq_iff_eq] at this
      rw [good.unique (List.mem_of_find?_eq_some hf) hg this.2]
  have hr : refresh s g.approval.client (.refresh g.id n) = (endGrants s (·.id != g.id), none) := by
    simp only [refresh, hf]
    rw [ite_eq_right (by simp [h1, h2]), ite_eq_right (by omega)]
  simp only [hr, true_and]
  refine ⟨fun g' hg' => by simpa using (List.mem_filter.mp hg').2, fun a ha he => ?_⟩
  obtain ⟨g', hg', hm⟩ := endGrants_access good (·.id != g.id) a ha
  exact absurd (hm.1.trans he) (by simpa using (List.mem_filter.mp hg').2)

/-- **An answer that gets lost doesn't sign the client out**: the last refresh token
it has gives new ones, which work. -/
theorem renews {s : State} (h : Reachable s) {g : Grant} (hg : g ∈ s.grants)
    (hl : live s g = true) {n : Nat} (hn : g.refresh = n ∨ g.previous = some n) :
    let r := refresh s g.approval.client (.refresh g.id n)
    ∃ a t, r.2 = some (a, t) ∧
      (use r.1 (.one a) (g.approval.client != cli)).2 = some g.approval.scope := by
  have good := reachable_good h
  have hf : (s.grants.find? fun x => live s x && x.approval.client == g.approval.client &&
      x.id == g.id) = some g := by
    cases hf : s.grants.find? _ with
    | none => have := List.find?_eq_none.mp hf g hg; simp [hl] at this
    | some x =>
      have := List.find?_some hf
      simp only [Bool.and_eq_true, beq_iff_eq] at this
      rw [good.unique (List.mem_of_find?_eq_some hf) hg this.2]
  simp only [refresh, hf]
  rw [ite_eq_left hn]
  exact ⟨_, _, rfl, by simp [use, newAccess, accessTtl]⟩

/-- Once a client uses the access token that came with the newest refresh token, that
is the only one that is still good. -/
theorem used_spends {s : State} {t : Token} {mcp : Bool} {scope : Scope}
    (hu : (use s t mcp).2 = some scope) {a : Access} {n : Nat} (ht : t = .one n)
    (hf : s.access.find? (·.token == n) = some a) :
    ∀ g ∈ (use s t mcp).1.grants, g.id = a.grant → a.unseen = some g.refresh → g.previous = none := by
  subst ht
  simp only [use, hf] at hu ⊢
  split at hu
  case isFalse => simp at hu
  rename_i hl
  rw [ite_eq_left hl]
  intro g hg hid hun
  obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hg
  split
  · rfl
  · rename_i hc
    rw [ite_eq_right hc] at hid hun
    exact absurd ⟨hid, hun⟩ hc

/-- **A code works once**, and only with the verifier, client, and address that it was
made for. -/
theorem code_once {s : State} {client v r client' v' r' : String} {n : Nat} {a : Approval}
    (h : (redeem s client n v r).2 = some a) :
    (∃ c ∈ s.codes, c.code = n ∧ c.approval = a ∧ c.challenge = v ∧ c.redirect = r ∧
      a.client = client ∧ s.now < c.expires) ∧
    (redeem (redeem s client n v r).1 client' n v' r').2 = none := by
  constructor
  · obtain ⟨c, hc, rfl⟩ := Option.map_eq_some_iff.mp h
    obtain ⟨h1, h2⟩ := Option.filter_eq_some_iff.mp hc
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h2
    exact ⟨c, List.mem_of_find?_eq_some h1, by simpa using List.find?_some h1, rfl, h2.1.1.2,
      h2.1.2, h2.2, h2.1.1.1⟩
  · have : (s.codes.filter (·.code != n)).find? (·.code == n) = none :=
      List.find?_eq_none.mpr fun c hc => by simpa using (List.mem_filter.mp hc).2
    simp [redeem, this]

end Ownlab.SignIn
