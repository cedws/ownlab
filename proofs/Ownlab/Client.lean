/-!
# Small decisions around the daemon

Who a sign-in's answer is from (`Browser::callback` in `ownlab-client/src/login.rs`), what may be
set in `config.toml` over the API (`edit` in `ownlab-daemon/src/api/settings.rs`), which download is
used (`ImageStore::pinned` in `ownlab-image/src/pinned.rs`), and what a resumed guest changes in
its files (`replace_words` in `ownlab-guest/src/adopt.rs`).
-/

namespace Ownlab.Client

/-! ## Signing in -/

inductive Answer
  | code (c : String)
  | refused
  deriving DecidableEq

/-- `callback`: of the request that a browser makes, its path and parameters. -/
def callback (state url : String) (path : String) (query : List (String × String)) : Option Answer :=
  if path ≠ "/callback" ∨ query.lookup "state" ≠ some state ∨ query.lookup "iss" ≠ some url then none
  else some (match query.lookup "code" with | some c => .code c | none => .refused)

/-- **A sign-in only ends with an answer to itself**: one that knows its secret state, and is of
the daemon that was asked. Any other page that the browser is sent to changes nothing. -/
theorem answer_own {state url path : String} {query : List (String × String)} {a : Answer}
    (h : callback state url path query = some a) :
    query.lookup "state" = some state ∧ query.lookup "iss" = some url := by
  unfold callback at h
  split at h
  · cases h
  · rename_i hn; simp only [not_or, Decidable.not_not] at hn; exact hn.2

/-! ## Settings -/

/-- A setting's table, if any, and name. -/
abbrev Key := Option String × String

abbrev File := Key → Option String

def change (f : File) (k : Key) (v : Option String) : Option File :=
  if k.1 = some "tools" ∨ k = (none, "tools") then none
  else some fun x => if x = k then v else f x

/-- `edit`. -/
def edit (f : File) (l : List (Key × Option String)) : Option File :=
  l.foldlM (fun f c => change f c.1 c.2) f

/-- **Which programs the daemon runs can't be set over the API**, and what isn't named stays. -/
theorem edit_spec {f g : File} {l : List (Key × Option String)} (h : edit f l = some g) :
    (∀ n, g (some "tools", n) = f (some "tools", n)) ∧
      ∀ k, k ∉ l.map (·.1) → g k = f k := by
  induction l generalizing f with
  | nil => simp [edit] at h; subst h; simp
  | cons c l ih =>
    simp only [edit, List.foldlM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨m, hm, h⟩ := h
    unfold change at hm
    split at hm
    · cases hm
    · rename_i hn
      injection hm with hm
      simp only [not_or] at hn
      obtain ⟨a, b⟩ := ih h
      refine ⟨fun n => ?_, fun k hk => ?_⟩
      · rw [a n, ← hm]
        exact ite_eq_right fun e => hn.1 (by rw [← e])
      · simp only [List.map_cons, List.mem_cons, not_or] at hk
        rw [b k hk.2, ← hm]
        exact ite_eq_right hk.1

/-! ## Downloads -/

/-- `pinned`: the file that is there, what a download gives, and the digest it is to have. What
is used, and the file that is there after. -/
def pinned (digest : String → Nat) (want : Nat) (there download : Option String) :
    Option String × Option String :=
  match there with
  | some c => if digest c = want then (some c, there) else fetch there
  | none => fetch there
where
  fetch (there : Option String) : Option String × Option String :=
    match download with
    | some c => if digest c = want then (some c, some c) else (none, there)
    | none => (none, there)

/-- **Only the file that this version was tested with is used**, whatever is there, and
whatever the server sends. -/
theorem pinned_right {digest : String → Nat} {want : Nat} {there download : Option String}
    {c : String} (h : (pinned digest want there download).1 = some c) : digest c = want := by
  have fetch : (pinned.fetch digest want download there).1 = some c → digest c = want := by
    unfold pinned.fetch
    intro h
    split at h
    · split at h
      · simp only [Option.some.injEq] at h; subst h; assumption
      · cases h
    · cases h
  unfold pinned at h
  split at h
  · split at h
    · simp only [Option.some.injEq] at h; subst h; assumption
    · exact fetch h
  · exact fetch h

/-- It isn't downloaded again once it is there. -/
theorem pinned_again {digest : String → Nat} {want : Nat} {there download : Option String}
    {c : String} (h : (pinned digest want there download).1 = some c) :
    (pinned digest want there download).2 = some c := by
  have fetch : (pinned.fetch digest want download there).1 = some c →
      (pinned.fetch digest want download there).2 = some c := by
    unfold pinned.fetch
    intro h
    split at h
    · split at h
      · rename_i hd; simpa [hd] using h
      · cases h
    · cases h
  unfold pinned at h ⊢
  split at h
  · split at h
    · rename_i hd; simpa [hd] using h
    · rename_i hd; simp only [hd, ↓reduceIte]; exact fetch h
  · exact fetch h

/-! ## A new identity -/

/-- `replace_words`: words, each with the white space after it. -/
def replace (changes : List (String × String)) (text : List (String × String)) :
    List (String × String) :=
  text.map fun (w, space) => ((changes.lookup w).getD w, space)

/-- **Each old name and address is replaced, once, and nothing else is**: an address that is
part of another isn't, nor is one that a change has put there. -/
theorem replace_spec (changes : List (String × String)) (text : List (String × String)) (i : Nat)
    (w space : String) (h : text[i]? = some (w, space)) :
    (replace changes text)[i]? = some ((changes.lookup w).getD w, space) := by
  simp [replace, h]

end Ownlab.Client
