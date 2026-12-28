/-!
# Who signs in to the registry

`TokenAuth` in `ownlab-daemon/src/registry.rs`. What a grant is good for is in
`Registry.lean`.
-/

namespace Ownlab.Tokens

structure Token where
  name : String
  /-- What its hash is of. -/
  secret : String
  expires : Option Nat
  deriving DecidableEq, Repr

/-- `authenticate`: all are compared, so that how long it takes says nothing. -/
def authenticate (l : List Token) (now : Nat) (secret : String) : Option Token :=
  (l.foldl (fun found t => if t.secret = secret then some t else found) none).filter
    fun t => t.expires.all (now < ·)

theorem fold_spec (l : List Token) (secret : String) (start : Option Token) :
    l.foldl (fun found t => if t.secret = secret then some t else found) start =
      ((l.reverse.find? fun t => t.secret == secret) <|> start) := by
  induction l generalizing start with
  | nil => rfl
  | cons a l ih =>
    rw [List.foldl_cons, ih, List.reverse_cons, List.find?_append]
    cases l.reverse.find? fun t => t.secret == secret with
    | some _ => rfl
    | none => by_cases h : a.secret = secret <;> simp [h]

/-- **Only a token's own secret gets what it is for, until it expires**, and always does.
Secrets are random, so no two are the same. -/
theorem authenticate_iff {l : List Token} {now : Nat} {secret : String} {t : Token}
    (hu : ∀ a ∈ l, ∀ b ∈ l, a.secret = b.secret → a = b) :
    authenticate l now secret = some t ↔
      t ∈ l ∧ t.secret = secret ∧ ∀ e, t.expires = some e → now < e := by
  unfold authenticate
  rw [fold_spec, Option.filter_eq_some_iff]
  have he : (t.expires.all (now < ·)) = true ↔ ∀ e, t.expires = some e → now < e := by
    cases t.expires <;> simp
  rw [he]
  constructor
  · rintro ⟨hf, hx⟩
    have hf : (l.reverse.find? fun t => t.secret == secret) = some t := by simpa using hf
    exact ⟨List.mem_reverse.1 (List.mem_of_find?_eq_some hf), by simpa using List.find?_some hf, hx⟩
  · rintro ⟨ht, hs, hx⟩
    refine ⟨?_, hx⟩
    cases hf : l.reverse.find? fun t => t.secret == secret with
    | none => exact absurd (List.find?_eq_none.1 hf t (List.mem_reverse.2 ht)) (by simp [hs])
    | some u =>
      have hm := List.mem_reverse.1 (List.mem_of_find?_eq_some hf)
      have : u.secret = secret := by simpa using List.find?_some hf
      rw [hu u hm t ht (this.trans hs.symm)]; rfl

end Ownlab.Tokens
