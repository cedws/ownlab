/-!
# What the host connects to (`ownlab-net/src/uplink.rs`)

Everything that instances send to the internet goes through the host, which looks at
each destination again, whatever the firewall let through.
-/

namespace Ownlab.Uplink

inductive Ip
  | v4 (n : Nat)
  | v6 (n : Nat)
  deriving DecidableEq, Repr

/-- `to_canonical`: an IPv4 address that is written as an IPv6 one. -/
def Ip.canonical : Ip → Ip
  | .v6 n => if n / 2 ^ 32 = 0xffff then .v4 (n % 2 ^ 32) else .v6 n
  | ip => ip

def ip4 (a b c d : Nat) : Nat := ((a * 256 + b) * 256 + c) * 256 + d

/-- What the DNS server asks for the host's own resolver. -/
def upstreamDns : Nat := ip4 169 254 0 53

def forbidden4 (n : Nat) : Bool :=
  -- This host, which `0.0.0.0` leads to, too.
  n / 2 ^ 24 = 0 || n / 2 ^ 24 = 127 ||
  -- Link-local, and with it cloud providers' metadata.
  n / 2 ^ 16 = 169 * 256 + 254 ||
  -- Multicast and broadcast.
  n / 2 ^ 28 = 14 || n = 2 ^ 32 - 1 ||
  -- Tailscale's service address.
  n = ip4 100 100 100 100

def forbidden6 (n : Nat) : Bool :=
  n = 0 || n = 1 || n / 2 ^ 120 = 0xff || n / 2 ^ 118 = 0xfe80 / 2 ^ 6 ||
  n = 0xfd7a115ca1e0 * 2 ^ 80 + 0x53

/-- `forbidden`. -/
def forbidden (ip : Ip) : Bool :=
  match ip.canonical with
  | .v4 n => forbidden4 n
  | .v6 n => forbidden6 n

/-- `resolve`. -/
def resolve (dst : Ip × Nat) (nameserver : Option Ip) (host : List Ip) : Option (Ip × Nat) :=
  if dst = (.v4 upstreamDns, 53) then nameserver.map (·, 53)
  else if forbidden dst.1 || host.contains dst.1.canonical then none
  else some dst

theorem canonical_idem (ip : Ip) : ip.canonical.canonical = ip.canonical := by
  cases ip with
  | v4 n => rfl
  | v6 n =>
    by_cases h : n / 2 ^ 32 = 0xffff <;> simp [Ip.canonical, h]

/-- **Nothing on the host itself can be reached**: neither its own addresses, nor its
loopback, nor what is only for its link, however they are written. Only the port
for DNS leads to its resolver. -/
theorem resolve_safe {dst target : Ip × Nat} {ns : Option Ip} {host : List Ip}
    (h : resolve dst ns host = some target) :
    (dst = (.v4 upstreamDns, 53) ∧ ns = some target.1 ∧ target.2 = 53) ∨
    (target = dst ∧ target.1.canonical ∉ host ∧ forbidden target.1.canonical = false) := by
  unfold resolve at h
  split at h
  · rename_i hd
    obtain ⟨ip, hns, rfl⟩ := Option.map_eq_some_iff.mp h
    exact .inl ⟨hd, hns, rfl⟩
  · split at h
    · simp at h
    · rename_i hn
      simp only [Bool.or_eq_true, not_or, Bool.not_eq_true, List.contains_eq_mem,
        decide_eq_false_iff_not] at hn
      obtain rfl := Option.some.inj h
      refine .inr ⟨rfl, hn.2, ?_⟩
      unfold forbidden at hn ⊢
      rw [canonical_idem]; exact hn.1

/-- What is forbidden, in ranges. -/
theorem forbidden4_iff {n : Nat} (h : n < 2 ^ 32) : forbidden4 n = true ↔
    n < ip4 1 0 0 0 ∨ (ip4 127 0 0 0 ≤ n ∧ n < ip4 128 0 0 0) ∨
    (ip4 169 254 0 0 ≤ n ∧ n < ip4 169 255 0 0) ∨ (ip4 224 0 0 0 ≤ n ∧ n < ip4 240 0 0 0) ∨
    n = ip4 255 255 255 255 ∨ n = ip4 100 100 100 100 := by
  simp only [forbidden4, Bool.or_eq_true, decide_eq_true_eq]
  simp only [ip4]
  omega

end Ownlab.Uplink
