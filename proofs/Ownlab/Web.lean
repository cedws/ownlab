/-!
# Who a request to the web console comes from

`ownlab-daemon/src/web/mod.rs` (`check_origin`, `bearer_token`, `session_token`),
`ownlab-api/src/auth.rs` (`Scope`), and `ownlab-daemon/src/api/routes.rs`
(`authorize`).
-/

namespace Ownlab.Web

inductive Level
  | read | write | admin
  deriving DecidableEq, Repr

def Level.rank : Level → Nat
  | .read => 0 | .write => 1 | .admin => 2

/-- What a client may do. No projects means all of them, and the host's own things. -/
structure Scope where
  level : Level
  projects : List String
  deriving DecidableEq, Repr

def Scope.all : Scope := ⟨.admin, []⟩

/-- `authorize`: whether this is enough for an operation that needs a level, on a
project or on something that is in none. -/
def Scope.allows (s : Scope) (need : Level) (project : Option String) : Bool :=
  need.rank ≤ s.level.rank && (s.projects.isEmpty || project.any (s.projects.contains ·))

/-- `Scope::within`. -/
def Scope.within (s o : Scope) : Bool :=
  s.level.rank ≤ o.level.rank &&
    (o.projects.isEmpty || (!s.projects.isEmpty && s.projects.all (o.projects.contains ·)))

/-- Written out and read again, which sorts it. -/
def Scope.normal (s : Scope) : Option Scope :=
  if s.level = .admin ∧ s.projects ≠ [] then none
  else some ⟨s.level, s.projects.eraseDups.mergeSort (fun a b => decide (a ≤ b))⟩

/-- `approve`: what a person gives, if it is no more than was asked for. -/
def approve (asked granted : Scope) : Option Scope :=
  granted.normal.filter (·.within asked)

/-- **One scope is within another exactly if it allows nothing that the other
doesn't.** -/
theorem within_iff {s o : Scope} :
    s.within o = true ↔ ∀ need project, s.allows need project = true → o.allows need project = true := by
  obtain ⟨sl, sp⟩ := s
  obtain ⟨ol, op⟩ := o
  constructor
  · intro h need project ha
    simp only [Scope.within, Scope.allows, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq,
      Option.any_eq_true, List.contains_iff_mem, List.all_eq_true, Bool.not_eq_true',
      List.isEmpty_iff] at h ha ⊢
    obtain ⟨h1, h2⟩ := h
    obtain ⟨h3, h4⟩ := ha
    refine ⟨by omega, h2.imp id fun ⟨hne, hall⟩ => ?_⟩
    rcases h4 with rfl | ⟨p, rfl, hp⟩
    · simp at hne
    · exact ⟨p, rfl, hall p hp⟩
  · intro h
    simp only [Scope.within, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq,
      List.contains_iff_mem, List.all_eq_true, Bool.not_eq_true', List.isEmpty_iff]
    cases sp with
    | nil =>
      have := h sl none (by simp [Scope.allows])
      simp [Scope.allows] at this
      exact ⟨this.1, .inl this.2⟩
    | cons p ps =>
      have key : ∀ q ∈ p :: ps, sl.rank ≤ ol.rank ∧ (op = [] ∨ q ∈ op) := fun q hq => by
        have := h sl (some q) (by simpa [Scope.allows] using hq)
        simpa [Scope.allows] using this
      refine ⟨(key p (by simp)).1, ?_⟩
      by_cases hop : op = []
      · exact .inl hop
      · exact .inr ⟨rfl, fun q hq => (key q hq).2.resolve_left hop⟩

/-- **What is approved allows nothing that wasn't asked for**, nor that the person
didn't give. -/
theorem approve_sound {asked granted s : Scope} (h : approve asked granted = some s) {need : Level}
    {project : Option String} (ha : s.allows need project = true) :
    asked.allows need project = true ∧ granted.allows need project = true := by
  obtain ⟨hn, hw⟩ := Option.filter_eq_some_iff.mp h
  refine ⟨within_iff.mp hw need project ha, ?_⟩
  unfold Scope.normal at hn
  split at hn
  · simp at hn
  obtain rfl := Option.some.inj hn
  have hmem : ∀ p, p ∈ granted.projects.eraseDups.mergeSort (fun a b => decide (a ≤ b)) ↔
      p ∈ granted.projects := by simp
  simp only [Scope.allows, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq,
    Option.any_eq_true, List.contains_iff_mem, List.isEmpty_iff, hmem] at ha ⊢
  refine ⟨ha.1, ha.2.imp (fun he => ?_) id⟩
  exact List.eq_nil_iff_forall_not_mem.mpr fun p hp => by
    have := (hmem p).mpr hp
    rw [he] at this; simp at this

/-! ## Requests -/

/-- A header that isn't text is `none` inside. -/
structure Request where
  host : Option String
  /-- Neither `GET` nor `HEAD`. -/
  writes : Bool
  upgrade : Bool
  path : String
  origin : Option (Option String)
  authorization : Option (Option String)
  cookies : List String

structure Site where
  authority : String
  origin : String

def cookieName : String := "__Host-ownlab-session"

def isSpace (c : Char) : Bool := c == ' ' || c == '\t'

def trim (s : List Char) : List Char :=
  ((s.dropWhile isSpace).reverse.dropWhile isSpace).reverse

def lower (c : Char) : Char := if 'A' ≤ c ∧ c ≤ 'Z' then Char.ofNat (c.toNat + 32) else c

/-- `bearer_token`: any `Authorization` counts as a token, though maybe not a proper one. -/
def Request.bearer (r : Request) : Option String :=
  r.authorization.map fun v =>
    let v := (v.getD "").toList
    let scheme := v.takeWhile (· != ' ')
    if ' ' ∈ v ∧ scheme.map lower = "bearer".toList then
      String.ofList (trim (v.drop (scheme.length + 1)))
    else ""

def splitOn (sep : Char) (s : List Char) : List (List Char) :=
  s.foldr (fun c acc => if c = sep then [] :: acc else (c :: acc.headD []) :: acc.tail) [[]]

def stripPrefix : List Char → List Char → Option (List Char)
  | [], s => some s
  | c :: cs, d :: ds => if c = d then stripPrefix cs ds else none
  | _ :: _, [] => none

/-- `session_token`. -/
def Request.session (r : Request) : Option String :=
  if r.authorization.isSome then none
  else (r.cookies.flatMap fun v => splitOn ';' v.toList).findSome? fun c =>
    (stripPrefix (cookieName.toList ++ ['=']) (trim c)).map String.ofList

inductive Verdict
  | answered | misdirected | crossOrigin
  deriving DecidableEq, Repr

/-- `check_origin`. -/
def check (site : Site) (r : Request) : Verdict :=
  if r.host ≠ some site.authority then .misdirected
  else
    let own := match r.origin with
      | some o => o == some site.origin
      | none => r.bearer.isSome || "/oauth/".toList.isPrefixOf r.path.toList || r.path == "/mcp"
    if (r.writes || r.upgrade) && !own then .crossOrigin else .answered

/-- Paths that don't look at the cookie. -/
def cookieless (path : String) : Prop := "/oauth/".toList <+: path.toList ∨ path = "/mcp"

/-- **Other sites can't use a signed-in browser**: a request that changes something,
or opens a terminal, in a session of the console says that it comes from the
console itself. -/
theorem session_same_origin {site : Site} {r : Request} (h : check site r = .answered)
    (hw : r.writes = true ∨ r.upgrade = true) (hp : ¬cookieless r.path) {t : String}
    (ht : r.session = some t) : r.origin = some (some site.origin) := by
  unfold check at h
  split at h
  · simp at h
  have hb : r.bearer = none := by
    unfold Request.session at ht
    split at ht
    · simp at ht
    · rename_i ha
      simp only [Option.isSome_iff_ne_none, ne_eq, Decidable.not_not] at ha
      simp [Request.bearer, ha]
  have hw' : (r.writes || r.upgrade) = true := by simpa using hw
  rw [hw'] at h
  cases ho : r.origin with
  | some o =>
    simp only [ho, Bool.true_and] at h
    split at h
    · simp at h
    · rename_i hown
      have : o = some site.origin := by simpa using hown
      rw [this]
  | none =>
    simp only [ho, hb, Option.isSome_none, Bool.false_or, Bool.true_and] at h
    split at h
    · simp at h
    · rename_i hown
      refine absurd ?_ hp
      unfold cookieless
      rw [← List.isPrefixOf_iff_prefix, ← beq_iff_eq (a := r.path), ← Bool.or_eq_true]
      exact Bool.not_eq_false _ ▸ fun e => hown (by rw [e]; rfl)

/-- **It is only answered under its own name**, so other names can't be made to lead
to it (DNS rebinding). -/
theorem answered_host {site : Site} {r : Request} (h : check site r = .answered) :
    r.host = some site.authority := by
  unfold check at h
  split at h
  · simp at h
  · rename_i hh; exact Decidable.not_not.mp hh

/-- A request is made with a token or in a session, never both. -/
theorem token_or_session (r : Request) : r.bearer = none ∨ r.session = none := by
  unfold Request.bearer Request.session
  cases r.authorization <;> simp

end Ownlab.Web
