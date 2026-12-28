import Ownlab.Uplink

/-!
# Clients nobody registered, and two small protocols

`ownlab-daemon/src/web/clients.rs`: where a client that identifies itself by a URL may be
sent back to with a code, and which addresses the daemon fetches such a URL from. Then
the frames that `exec` speaks (`ownlab-api/src/guest.rs`), and the request for a socket
(`ownlab-net/src/uplink.rs`).
-/

namespace Ownlab.Clients
open Uplink

structure Url where
  scheme : String
  user : String
  password : Option String
  host : String
  /-- Unless it is the scheme's own. -/
  port : Option Nat
  path : String
  query : Option String
  fragment : Option String
  deriving DecidableEq

/-- `is_loopback`. -/
def Url.loopback (u : Url) : Bool := ["localhost", "127.0.0.1", "[::1]"].contains u.host

def Url.portless (u : Url) : Url := { u with port := none }

/-- `allows_redirect`. `https` ones are compared as they are written, which is as good as
comparing what they mean if it says yes. -/
def allows (published : List Url) (asked : Url) : Bool :=
  if asked.fragment.isSome || asked.user ≠ "" || asked.password.isSome then false
  else if asked.scheme = "https" then published.contains asked
  else if asked.scheme = "http" && asked.loopback then
    published.any fun r => r.portless = asked.portless
  else false

/-- **A code is only sent where the client published**, or to a port of the user's own
machine, on a path that it published. -/
theorem allows_iff {published : List Url} {asked : Url} : allows published asked ↔
    asked.fragment = none ∧ asked.user = "" ∧ asked.password = none ∧
    ((asked.scheme = "https" ∧ asked ∈ published) ∨
     (asked.scheme = "http" ∧ asked.loopback ∧
       ∃ r ∈ published, r.host = asked.host ∧ r.path = asked.path ∧ r.query = asked.query ∧
         r.scheme = "http" ∧ r.user = "" ∧ r.password = none ∧ r.fragment = none)) := by
  unfold allows
  cases asked with
  | mk scheme user password host port path query fragment =>
  simp only [Url.portless]
  constructor
  · intro h
    split at h
    · cases h
    · rename_i hc
      simp only [Bool.or_eq_true, not_or, Option.isSome_iff_ne_none, ne_eq, Decidable.not_not,
        decide_eq_true_eq] at hc
      obtain ⟨⟨hf, hu⟩, hp⟩ := hc
      refine ⟨hf, hu, hp, ?_⟩
      split at h
      · rename_i hs; exact .inl ⟨hs, by simpa using h⟩
      · split at h
        · rename_i hs
          simp only [Bool.and_eq_true, decide_eq_true_eq] at hs
          obtain ⟨r, hr, he⟩ := List.any_eq_true.1 h
          simp only [decide_eq_true_eq, Url.mk.injEq] at he
          exact .inr ⟨hs.1, hs.2, r, hr, he.2.2.2.1, he.2.2.2.2.2.1, he.2.2.2.2.2.2.1,
            he.1.trans hs.1, he.2.1.trans hu, he.2.2.1.trans hp, he.2.2.2.2.2.2.2.trans hf⟩
        · cases h
  · rintro ⟨rfl, rfl, rfl, ⟨rfl, h⟩ | ⟨rfl, hl, r, hr, a, b, c, d, e, f, g⟩⟩
    · simpa using h
    · simp only [Option.isSome_none, ne_eq, not_true_eq_false, decide_false, Bool.or_self,
        Bool.false_eq_true, ↓reduceIte, hl, String.reduceEq, decide_true, Bool.and_self]
      exact List.any_eq_true.2 ⟨r, hr, by simp [a, b, c, d, e, f, g]⟩

/-- `is_public`. -/
def public4 (n : Nat) : Bool :=
  let a := n / 2 ^ 24
  let b := n / 2 ^ 16 % 256
  let c := n / 2 ^ 8 % 256
  !(a = 10 || (a = 172 && 16 ≤ b && b < 32) || (a = 192 && b = 168) || a = 127 ||
    (a = 169 && b = 254) || (a = 192 && b = 0 && c = 2) || (a = 198 && b = 51 && c = 100) ||
    (a = 203 && b = 0 && c = 113) || a = 0 || a ≥ 224 || (a = 100 && 64 ≤ b && b < 128) ||
    (a = 192 && b = 0 && c = 0) || (a = 198 && 18 ≤ b && b < 20))

def public6 (n : Nat) : Bool :=
  let s := n / 2 ^ 112
  let t := n / 2 ^ 96 % 2 ^ 16
  0x2000 ≤ s && s < 0x4000 && s ≠ 0x2002 && !(s = 0x2001 && (t = 0xdb8 || t = 0))

def isPublic (ip : Ip) : Bool :=
  match ip.canonical with
  | .v4 n => public4 n
  | .v6 n => public6 n

/-- **What a client says about itself is only fetched from the internet**: not from the
host's networks, instances, or the tailnet, however the address is written. -/
theorem public_spec {ip : Ip} (h : isPublic ip) : forbidden ip = false ∧
    match ip.canonical with
    | .v4 n => ¬ (ip4 10 0 0 0 ≤ n ∧ n < ip4 11 0 0 0) ∧ ¬ (ip4 172 16 0 0 ≤ n ∧ n < ip4 172 32 0 0) ∧
        ¬ (ip4 192 168 0 0 ≤ n ∧ n < ip4 192 169 0 0) ∧ ¬ (ip4 100 64 0 0 ≤ n ∧ n < ip4 100 128 0 0)
    | .v6 n => 2 ^ 125 ≤ n ∧ n < 2 ^ 126 := by
  unfold isPublic at h
  unfold forbidden
  split at h
  · rename_i n hn
    rw [hn]
    simp only [public4, Bool.not_eq_true', Bool.or_eq_false_iff, Bool.and_eq_false_iff,
      decide_eq_false_iff_not] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h10, h172⟩, h192⟩, h127⟩, h169⟩, -⟩, -⟩, -⟩, h0⟩, h224⟩, h100⟩, -⟩, -⟩ := h
    simp only [forbidden4, Bool.or_eq_false_iff, decide_eq_false_iff_not]
    simp only [ip4]
    refine ⟨⟨⟨⟨⟨⟨h0, h127⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_, ?_, ?_, ?_⟩
    · clear h10 h172 h192 h127 h0 h224 h100; omega
    · clear h10 h172 h192 h127 h0 h169 h100; omega
    · clear h10 h172 h192 h127 h0 h169 h100; omega
    · clear h10 h172 h192 h127 h0 h169 h224; omega
    · clear h100 h172 h192 h127 h0 h169 h224; omega
    · clear h100 h10 h192 h127 h0 h169 h224; omega
    · clear h100 h10 h172 h127 h0 h169 h224; omega
    · clear h10 h172 h192 h127 h0 h169 h224; omega
  · rename_i n hn
    rw [hn]
    simp only [public6, Bool.and_eq_true, decide_eq_true_eq] at h
    simp only [forbidden6, Bool.or_eq_false_iff, decide_eq_false_iff_not]
    omega

/-! ## Frames -/

def maxPayload : Nat := 4 * 2 ^ 20

/-- `encode`, in bytes. -/
def encode (kind : Nat) (payload : List Nat) : List Nat :=
  let n := payload.length
  kind :: n / 2 ^ 24 :: n / 2 ^ 16 % 256 :: n / 2 ^ 8 % 256 :: n % 256 :: payload

/-- `read`: a frame, and what comes after it. -/
def read : List Nat → Option ((Nat × List Nat) × List Nat)
  | kind :: a :: b :: c :: d :: rest =>
    let n := ((a * 256 + b) * 256 + c) * 256 + d
    if maxPayload < n ∨ rest.length < n then none else some ((kind, rest.take n), rest.drop n)
  | _ => none

/-- **What is read is what was sent**, frame by frame, wherever the output of a program
looks like a frame itself. -/
theorem read_encode (kind : Nat) {payload : List Nat} (rest : List Nat)
    (h : payload.length ≤ maxPayload) :
    read (encode kind payload ++ rest) = some ((kind, payload), rest) := by
  have hn : ((payload.length / 2 ^ 24 * 256 + payload.length / 2 ^ 16 % 256) * 256 +
      payload.length / 2 ^ 8 % 256) * 256 + payload.length % 256 = payload.length := by omega
  simp only [encode, List.cons_append, read, hn]
  rw [ite_eq_right (by simp only [List.length_append]; omega)]
  simp

/-- No guest makes the daemon take more than this at once. -/
theorem read_limited {bytes rest : List Nat} {kind : Nat} {payload : List Nat}
    (h : read bytes = some ((kind, payload), rest)) : payload.length ≤ maxPayload := by
  unfold read at h
  split at h
  · simp only at h
    split at h
    · cases h
    · rename_i hn
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      rw [← h.1.2, List.length_take]; omega
  · cases h

end Ownlab.Clients
