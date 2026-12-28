/-!
# The OCI registry

`ownlab-registry`: which repository a request is about (`route`), who may do what
(`covers`, `require`), and that what was pushed can be pulled (`Registry`).

A blob is called by the digest of its content, so a content is what a digest stands for
here.
-/

namespace Ownlab.Registry

/-! ## Requests -/

/-- A path under `/v2/`, a repository's name being the list of its components. -/
inductive Route
  | tags (repo : List String)
  | manifest (repo : List String) (reference : String)
  | blob (repo : List String) (digest : String)
  | uploads (repo : List String)
  | upload (repo : List String) (id : String)
  deriving DecidableEq

/-- `route`, on what is between the slashes, last to first. -/
def routeRev : List String → Option Route
  | "list" :: "tags" :: r :: repo => some (.tags (r :: repo).reverse)
  | x :: "manifests" :: r :: repo => some (.manifest (r :: repo).reverse x)
  | x :: "blobs" :: r :: repo =>
    if ':' ∈ x.toList then some (.blob (r :: repo).reverse x)
    else if x = "uploads" then some (.uploads (r :: repo).reverse) else none
  | "" :: "uploads" :: "blobs" :: r :: repo => some (.uploads (r :: repo).reverse)
  | x :: "uploads" :: "blobs" :: r :: repo => some (.upload (r :: repo).reverse x)
  | _ => none

def route (parts : List String) : Option Route := routeRev parts.reverse

/-- What clients ask for. -/
def Route.path : Route → List String
  | .tags repo => repo ++ ["tags", "list"]
  | .manifest repo r => repo ++ ["manifests", r]
  | .blob repo d => repo ++ ["blobs", d]
  | .uploads repo => repo ++ ["blobs", "uploads", ""]
  | .upload repo id => repo ++ ["blobs", "uploads", id]

/-- **A request is about the repository it names**, even if its components are `blobs`,
`uploads`, `tags` or `manifests`: no name is out of reach, or stands for another one. -/
theorem route_path (t : Route) (hr : ∀ repo, (t = .tags repo ∨ (∃ x, t = .manifest repo x) ∨
      (∃ x, t = .blob repo x) ∨ t = .uploads repo ∨ ∃ x, t = .upload repo x) → repo ≠ [])
    (hb : ∀ repo x, t = .blob repo x → ':' ∈ x.toList)
    (hu : ∀ repo x, t = .upload repo x → x ≠ "") : route t.path = some t := by
  have split : ∀ repo : List String, repo ≠ [] → ∃ a l, repo.reverse = a :: l := by
    intro repo h
    cases h' : repo.reverse with
    | nil => exact absurd (List.reverse_eq_nil_iff.1 h') h
    | cons a l => exact ⟨a, l, rfl⟩
  have back : ∀ {repo : List String} {a l}, repo.reverse = a :: l → (a :: l).reverse = repo := by
    intro repo a l h; rw [← h, List.reverse_reverse]
  cases t with
  | tags repo =>
    obtain ⟨a, l, h⟩ := split repo (hr repo (.inl rfl))
    simp only [route, Route.path, List.reverse_append, List.reverse_cons, List.reverse_nil,
      List.nil_append, List.cons_append, h, routeRev, back h]
  | manifest repo x =>
    obtain ⟨a, l, h⟩ := split repo (hr repo (.inr (.inl ⟨x, rfl⟩)))
    simp only [route, Route.path, List.reverse_append, List.reverse_cons, List.reverse_nil,
      List.nil_append, List.cons_append, h]
    unfold routeRev; split <;> simp_all
  | blob repo x =>
    obtain ⟨a, l, h⟩ := split repo (hr repo (.inr (.inr (.inl ⟨x, rfl⟩))))
    have hx := hb repo x rfl
    simp only [route, Route.path, List.reverse_append, List.reverse_cons, List.reverse_nil,
      List.nil_append, List.cons_append, h]
    unfold routeRev; split <;> simp_all
  | uploads repo =>
    obtain ⟨a, l, h⟩ := split repo (hr repo (.inr (.inr (.inr (.inl rfl)))))
    simp only [route, Route.path, List.reverse_append, List.reverse_cons, List.reverse_nil,
      List.nil_append, List.cons_append, h]
    unfold routeRev; split <;> simp_all
  | upload repo x =>
    obtain ⟨a, l, h⟩ := split repo (hr repo (.inr (.inr (.inr (.inr ⟨x, rfl⟩)))))
    have hx := hu repo x rfl
    simp only [route, Route.path, List.reverse_append, List.reverse_cons, List.reverse_nil,
      List.nil_append, List.cons_append, h]
    unfold routeRev; split <;> simp_all

/-! ## Who may do what -/

/-- What a token is for: patterns for repositories are a name, a name with `/*`, or `*`. -/
inductive Pattern
  | all
  | under (repo : List String)
  | exact (repo : List String)

structure Grant where
  push : Bool
  repositories : List Pattern

def Pattern.covers (repo : List String) : Pattern → Bool
  | .all => true
  | .exact r => r == repo
  | .under r => r.isPrefixOf repo && r.length < repo.length

def Grant.covers (g : Grant) (repo : List String) : Bool :=
  g.repositories.isEmpty || g.repositories.any (·.covers repo)

/-- `require`. -/
def Grant.may (g : Grant) (repo : List String) (push : Bool) : Bool := g.covers repo && (g.push || !push)

/-! ## The store -/

section Store
variable {R D T : Type} [DecidableEq R] [DecidableEq D] [DecidableEq T]

structure Store (R D T : Type) where
  blobs : List D
  layers : List (R × D)
  /-- The manifests of each repository. -/
  revisions : List (R × D)
  tags : List ((R × T) × D)

def Store.empty : Store R D T := ⟨[], [], [], []⟩

/-- What a manifest's content refers to: blobs, and other manifests. -/
structure Refs (D : Type) where
  blobs : D → List D
  children : D → List D

inductive Op (R D T : Type)
  | upload (repo : R) (d : D)
  | mount (repo from_ : R) (d : D)
  | put (repo : R) (tag : Option T) (m : D)
  | untag (repo : R) (tag : T)
  | delete (repo : R) (m : D)
  /-- `gc`; `young` are the blobs it leaves for being new. -/
  | gc (young : List D)

def Store.hasBlob (s : Store R D T) (repo : R) (d : D) : Bool :=
  (repo, d) ∈ s.layers && d ∈ s.blobs

/-- What `put_manifest` wants to be there. -/
def Store.complete (s : Store R D T) (refs : Refs D) (repo : R) (m : D) : Bool :=
  (refs.blobs m).all (s.hasBlob repo) && (refs.children m).all fun d => (repo, d) ∈ s.revisions

def Store.live (s : Store R D T) (refs : Refs D) : List D :=
  s.revisions.flatMap fun (_, m) => m :: refs.blobs m

def step (refs : Refs D) (s : Store R D T) : Op R D T → Store R D T
  | .upload repo d => { s with blobs := d :: s.blobs, layers := (repo, d) :: s.layers }
  | .mount repo from_ d =>
    if s.hasBlob from_ d then { s with layers := (repo, d) :: s.layers } else s
  | .put repo tag m =>
    if s.complete refs repo m then
      { s with
        blobs := m :: s.blobs
        revisions := (repo, m) :: s.revisions
        tags := match tag with
          | none => s.tags
          | some t => ((repo, t), m) :: s.tags.filter (·.1 ≠ (repo, t)) }
    else s
  | .untag repo t => { s with tags := s.tags.filter (·.1 ≠ (repo, t)) }
  | .delete repo m =>
    { s with
      revisions := s.revisions.filter (· ≠ (repo, m))
      tags := s.tags.filter fun ((r, _), d) => ¬ (r = repo ∧ d = m) }
  | .gc young =>
    let blobs := s.blobs.filter fun d => d ∈ s.live refs ∨ d ∈ young
    { s with blobs, layers := s.layers.filter fun (_, d) => d ∈ blobs }

/-- Tags are of manifests that are there, and those have all that they refer to. -/
structure Store.Good (s : Store R D T) (refs : Refs D) : Prop where
  tagged : ∀ r t m, ((r, t), m) ∈ s.tags → (r, m) ∈ s.revisions
  stored : ∀ r m, (r, m) ∈ s.revisions → m ∈ s.blobs
  whole : ∀ r m, (r, m) ∈ s.revisions → ∀ d ∈ refs.blobs m, (r, d) ∈ s.layers ∧ d ∈ s.blobs

omit [DecidableEq R] [DecidableEq D] [DecidableEq T] in
theorem empty_good (refs : Refs D) : (Store.empty : Store R D T).Good refs :=
  ⟨by simp [Store.empty], by simp [Store.empty], by simp [Store.empty]⟩

/-- **What was pushed can be pulled**: whatever is uploaded, deleted and collected
afterwards, a manifest that is in a repository has all its layers there. -/
theorem step_good {refs : Refs D} {s : Store R D T} (h : s.Good refs) (op : Op R D T) :
    (step refs s op).Good refs := by
  obtain ⟨a, b, c⟩ := h
  cases op with
  | upload repo d =>
    exact ⟨a, fun r m hm => List.mem_cons_of_mem _ (b r m hm),
      fun r m hm d hd => ⟨List.mem_cons_of_mem _ (c r m hm d hd).1, List.mem_cons_of_mem _ (c r m hm d hd).2⟩⟩
  | mount repo from_ d =>
    simp only [step]; split
    · exact ⟨a, b, fun r m hm d hd => ⟨List.mem_cons_of_mem _ (c r m hm d hd).1, (c r m hm d hd).2⟩⟩
    · exact ⟨a, b, c⟩
  | put repo tag m =>
    simp only [step]; split
    · rename_i hc
      simp only [Store.complete, Store.hasBlob, Bool.and_eq_true, List.all_eq_true,
        decide_eq_true_eq] at hc
      refine ⟨?_, ?_, ?_⟩
      · intro r t d hd
        cases tag with
        | none => exact List.mem_cons_of_mem _ (a r t d hd)
        | some t' =>
          rcases List.mem_cons.1 hd with hd | hd
          · cases hd; exact List.mem_cons_self
          · exact List.mem_cons_of_mem _ (a r t d (List.mem_filter.1 hd).1)
      · intro r d hd
        rcases List.mem_cons.1 hd with hd | hd
        · cases hd; exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ (b r d hd)
      · intro r n hn d hd
        rcases List.mem_cons.1 hn with hn | hn
        · cases hn; exact ⟨(hc.1 d hd).1, List.mem_cons_of_mem _ (hc.1 d hd).2⟩
        · exact ⟨(c r n hn d hd).1, List.mem_cons_of_mem _ (c r n hn d hd).2⟩
    · exact ⟨a, b, c⟩
  | untag repo t => exact ⟨fun r t m hm => a r t m (List.mem_filter.1 hm).1, b, c⟩
  | delete repo m =>
    refine ⟨fun r t d hd => ?_, fun r d hd => b r d (List.mem_filter.1 hd).1,
      fun r d hd => c r d (List.mem_filter.1 hd).1⟩
    obtain ⟨hd, hne⟩ := List.mem_filter.1 hd
    refine List.mem_filter.2 ⟨a r t d hd, ?_⟩
    simpa using hne
  | gc young =>
    have live : ∀ r m, (r, m) ∈ s.revisions → ∀ d, d = m ∨ d ∈ refs.blobs m → d ∈ s.live refs := by
      intro r m hm d hd
      exact List.mem_flatMap.2 ⟨(r, m), hm, List.mem_cons.2 hd⟩
    refine ⟨a, fun r m hm => ?_, fun r m hm d hd => ?_⟩
    · exact List.mem_filter.2 ⟨b r m hm, by simp [live r m hm m (.inl rfl)]⟩
    · have : d ∈ s.blobs.filter fun d => d ∈ s.live refs ∨ d ∈ young :=
        List.mem_filter.2 ⟨(c r m hm d hd).2, by simp [live r m hm d (.inr hd)]⟩
      exact ⟨List.mem_filter.2 ⟨(c r m hm d hd).1, by simpa using this⟩, this⟩

/-- Collecting garbage changes no repository's manifests and tags, and deletes nothing that
is new. -/
theorem gc_spec (refs : Refs D) (s : Store R D T) (young : List D) :
    (step refs s (.gc young)).revisions = s.revisions ∧ (step refs s (.gc young)).tags = s.tags ∧
      ∀ d ∈ s.blobs, d ∈ young → d ∈ (step refs s (.gc young)).blobs :=
  ⟨rfl, rfl, fun d hd hy => List.mem_filter.2 ⟨hd, by simp [hy]⟩⟩

/-! ## Who can read what -/

/-- What `dispatch` lets a client do that may push to, and pull from, these. -/
def Op.allowed (pull push : R → Bool) : Op R D T → Bool
  | .upload repo _ | .put repo _ _ | .untag repo _ | .delete repo _ => push repo
  | .mount repo from_ _ => push repo && pull from_
  | .gc _ => true

/-- What a client can read: blobs by their digest, and manifests. -/
def Store.readable (s : Store R D T) (pull : R → Bool) (d : D) : Prop :=
  ∃ r, pull r ∧ ((r, d) ∈ s.layers ∨ (r, d) ∈ s.revisions)

/-- **A token can't get at what is in repositories it isn't for**, by knowing its digest or
by mounting it: after anything it may do, it can read what it could read before, and what
it sent itself. -/
theorem no_leak {refs : Refs D} {s : Store R D T} {pull push : R → Bool} {op : Op R D T}
    (h : op.allowed pull push) {d : D} (hd : (step refs s op).readable pull d) :
    s.readable pull d ∨ (∃ r, op = .upload r d) ∨ ∃ r t, op = .put r t d := by
  obtain ⟨r, hr, hd⟩ := hd
  cases op with
  | upload repo e =>
    rcases hd with hd | hd
    · rcases List.mem_cons.1 hd with hd | hd
      · cases hd; exact .inr (.inl ⟨_, rfl⟩)
      · exact .inl ⟨r, hr, .inl hd⟩
    · exact .inl ⟨r, hr, .inr hd⟩
  | mount repo from_ e =>
    simp only [step] at hd
    split at hd
    · rename_i hb
      simp only [Store.hasBlob, Bool.and_eq_true, decide_eq_true_eq] at hb
      simp only [Op.allowed, Bool.and_eq_true] at h
      rcases hd with hd | hd
      · rcases List.mem_cons.1 hd with hd | hd
        · cases hd; exact .inl ⟨from_, h.2, .inl hb.1⟩
        · exact .inl ⟨r, hr, .inl hd⟩
      · exact .inl ⟨r, hr, .inr hd⟩
    · exact .inl ⟨r, hr, hd⟩
  | put repo tag m =>
    simp only [step] at hd
    split at hd
    · rcases hd with hd | hd
      · exact .inl ⟨r, hr, .inl hd⟩
      · rcases List.mem_cons.1 hd with hd | hd
        · cases hd; exact .inr (.inr ⟨_, _, rfl⟩)
        · exact .inl ⟨r, hr, .inr hd⟩
    · exact .inl ⟨r, hr, hd⟩
  | untag repo t => exact .inl ⟨r, hr, hd⟩
  | delete repo m =>
    exact .inl ⟨r, hr, hd.imp id fun hd => (List.mem_filter.1 hd).1⟩
  | gc young =>
    exact .inl ⟨r, hr, hd.imp (fun hd => (List.mem_filter.1 hd).1) id⟩

end Store

end Ownlab.Registry
