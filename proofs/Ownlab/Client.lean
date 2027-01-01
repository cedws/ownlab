import Ownlab.Small

/-!
# Small decisions around the daemon

Who a sign-in's answer is from (`Browser::callback` in `ownlab-client/src/login.rs`), what may be
set in `config.toml` over the API (`edit` in `ownlab-daemon/src/api/settings.rs`), which download is
used (`ImageStore::pinned` in `ownlab-image/src/pinned.rs`), what a resumed guest changes in
its files (`replace_words` in `ownlab-guest/src/adopt.rs`), and what a workload is called if nobody
says (`generated_name` in `ownlab-cli/src/parse.rs`).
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

/-! ## Names for workloads -/

/-- A letter of an image's name. ASCII only, as `to_ascii_lowercase`. -/
def letter (c : Char) : Char :=
  if 'A' ≤ c ∧ c ≤ 'Z' then c.toLower else if isLower c || isDigit c then c else '-'

def dashes (l : List Char) : List Char := l.dropWhile (· == '-')

/-- `named`: the last part of an image's name, and random letters. -/
def named (base suffix : List Char) : List Char :=
  let clean := (dashes (dashes (base.map letter)).reverse).reverse.take 40
  let start := match clean with | c :: _ => isLower c | [] => false
  (if start then clean else "run-".toList ++ clean) ++ '-' :: suffix

def plain (c : Char) : Bool := isLower c || isDigit c || c == '-'

theorem letter_plain (c : Char) : plain (letter c) = true := by
  unfold letter
  split
  · rename_i h
    obtain ⟨n, hn, rfl⟩ : ∃ n : Nat, n < 128 ∧ c = Char.ofNat n := by
      have h2 : c.toNat ≤ 90 := h.2
      exact ⟨c.toNat, by omega, (Char.ofNat_toNat c).symm⟩
    revert h
    have : ∀ n < 128, 'A' ≤ Char.ofNat n ∧ Char.ofNat n ≤ 'Z' → plain (Char.ofNat n).toLower = true := by
      decide
    exact this n hn
  · split
    · rename_i h; simp only [plain, h, Bool.true_or]
    · rfl

/-- **A workload that isn't given a name gets a valid one**, whatever its image is called. -/
theorem named_valid (base : List Char) {suffix : List Char} (hl : suffix.length = 5)
    (hs : ∀ c ∈ suffix, isLower c = true) : validName (named base suffix) = true := by
  have hclean : ∀ c ∈ (dashes (dashes (base.map letter)).reverse).reverse.take 40, plain c = true := by
    intro c hc
    have h1 := List.mem_reverse.1 (List.mem_of_mem_take hc)
    have h2 := List.mem_reverse.1 ((List.dropWhile_suffix _).subset h1)
    have h3 := (List.dropWhile_suffix _).subset h2
    obtain ⟨d, _, rfl⟩ := List.mem_map.1 h3
    exact letter_plain d
  have hlen : ((dashes (dashes (base.map letter)).reverse).reverse.take 40).length ≤ 40 := by
    rw [List.length_take]; omega
  unfold named
  generalize (dashes (dashes (base.map letter)).reverse).reverse.take 40 = clean at hclean hlen
  have key : ∀ front : List Char, (∃ c r, front = c :: r ∧ isLower c = true) → front.length ≤ 44 →
      (∀ c ∈ front, plain c = true) → validName (front ++ '-' :: suffix) = true := by
    rintro _ ⟨c, r, rfl, hc⟩ hlen hall
    have hlast : ((c :: r) ++ '-' :: suffix).getLast? ≠ some '-' := by
      obtain ⟨x, hx⟩ : ∃ x, suffix.getLast? = some x := by
        cases h : suffix.getLast? with
        | some x => exact ⟨x, rfl⟩
        | none => rw [List.getLast?_eq_none_iff] at h; subst h; cases hl
      have hm := hs x (List.mem_of_getLast? hx)
      have : ((c :: r) ++ '-' :: suffix).getLast? = some x := by
        rw [List.getLast?_append, List.getLast?_cons, hx]; rfl
      rw [this]; rintro ⟨⟩; exact absurd hm (by decide)
    simp only [List.cons_append] at hlast ⊢
    simp only [validName, Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne, List.all_eq_true]
    refine ⟨⟨⟨?_, hc⟩, hlast⟩, fun x hx => ?_⟩
    · simp only [List.length_cons, List.length_append] at hlen ⊢; omega
    · rcases List.mem_append.1 (List.cons_append ▸ hx) with h | h
      · exact hall x h
      · rcases List.mem_cons.1 h with rfl | h
        · rfl
        · simp [hs x h]
  cases clean with
  | nil => exact key _ ⟨'r', _, rfl, rfl⟩ (by decide) (by decide)
  | cons c r =>
    simp only
    split
    · rename_i h; exact key _ ⟨c, r, rfl, h⟩ (by omega) hclean
    · refine key _ ⟨'r', _, rfl, rfl⟩ (by simp at hlen ⊢; omega) fun x hx => ?_
      rcases List.mem_append.1 hx with h | h
      · have : ∀ y ∈ "run-".toList, plain y = true := by decide
        exact this x h
      · exact hclean x h

end Ownlab.Client
