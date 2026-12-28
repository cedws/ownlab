import Ownlab.FirewallSets

/-!
# What the ruleset allows

`forward_accept_iff` says exactly which routed packets get through; the rest
follows from it. `prerouting_source` is what makes source addresses mean
something in it.
-/

namespace Ownlab.Firewall

open Nft

/-- The interfaces are told apart: an instance's is neither of the others. -/
theorem tap_ne_tailnet {n : List Char} (h : isTap n) : n ≠ tailnetIf := by
  rintro rfl; exact absurd h (by decide)

theorem tap_ne_uplink {n : List Char} (h : isTap n) : n ≠ uplinkIf := by
  rintro rfl; exact absurd h (by decide)

/-- Whether an accepting rule, or one after it, lets the packet through. -/
theorem run_accept {policy : Verdict} {p : Packet} {conds : List Match} {rest : List Rule} :
    run policy p (⟨conds, .accept⟩ :: rest) = .accept ↔
      conds.all (·.holds p) = true ∨ run policy p rest = .accept := by
  rw [run_cons]; cases conds.all (·.holds p) <;> simp

theorem run_refuse {policy v : Verdict} {p : Packet} {conds : List Match} {rest : List Rule}
    (h : v ≠ .accept) :
    run policy p (⟨conds, v⟩ :: rest) = .accept ↔
      conds.all (·.holds p) = false ∧ run policy p rest = .accept := by
  rw [run_cons]; cases conds.all (·.holds p) <;> simp [h]

theorem run_nil {policy : Verdict} {p : Packet} : run policy p [] = policy := rfl

section holds
variable {p : Packet}
theorem fromTap_holds : fromTap.holds p = isTap p.iif := rfl
theorem toTap_holds : toTap.holds p = isTap p.oif := rfl
theorem iif_holds {n} : (Match.iif (.is n)).holds p = (p.iif == n) := rfl
theorem oif_holds {n} : (Match.oif (.is n)).holds p = (p.oif == n) := rfl
theorem count_holds : Match.count.holds p = true := rfl
theorem marked_holds {n} : (Match.marked n).holds p = (p.mark == n) := rfl
theorem l4proto_holds {n} : (Match.l4proto n).holds p = (p.l4 == n) := rfl
theorem ctState_holds {l} : (Match.ctState l).holds p = l.contains p.ct := rfl
theorem ctReply_holds : Match.ctReply.holds p = p.reply := rfl
theorem dport_holds {n} : (Match.dport n).holds p = (p.dport == n) := rfl
theorem ipv6_holds : Match.ipv6.holds p = (p.family == .v6) := rfl
theorem ethertypeIpv4_holds : Match.ethertypeIpv4.holds p = (p.family == .v4) := rfl
theorem dest4_holds {a} : (Match.dest4 a).holds p = (p.family == .v4 && p.dst == a) := rfl
theorem icmpEchoRequest_holds : Match.icmpEchoRequest.holds p =
    (p.family == .v4 && p.l4 == 1 && p.icmpType == 8) := rfl
theorem icmp6TypeIn_holds {s} : (Match.icmp6TypeIn s).holds p =
    (p.family == .v6 && p.l4 == 58 && s.has [.num p.icmpType]) := rfl
/-- The fields are of the packet's family. -/
def Reads (p : Packet) (fields : List Field) : Bool :=
  fields.all fun f => f.family.all (· == p.family)
theorem lookup_holds {fs s i} : (Match.lookup fs s i).holds p =
    (Reads p fs && (s.has (fs.map (·.load p)) != i)) := rfl
theorem load_iif : Field.load p .iif = .name p.iif := rfl
theorem load_src4 : Field.load p .src4 = .num p.src := rfl
theorem load_src6 : Field.load p .src6 = .num p.src := rfl
theorem load_dst4 : Field.load p .dst4 = .num p.dst := rfl
theorem load_l4proto : Field.load p .l4proto = .num p.l4 := rfl
theorem load_dport : Field.load p .dport = .num p.dport := rfl
theorem reads_service {f : Field} : Reads p [f, .l4proto, .dport] = Reads p [f] := rfl

theorem reads_flow4 : Reads p flow4 = (p.family == .v4) := by
  cases h : p.family <;> simp [Reads, flow4, Field.family, h] <;> decide
theorem reads_flow6 : Reads p flow6 = (p.family == .v6) := by
  cases h : p.family <;> simp [Reads, flow6, Field.family, h] <;> decide
theorem reads_src4 : Reads p [.src4] = (p.family == .v4) := by
  cases h : p.family <;> simp [Reads, Field.family, h] <;> decide
theorem reads_src6 : Reads p [.src6] = (p.family == .v6) := by
  cases h : p.family <;> simp [Reads, Field.family, h] <;> decide
theorem reads_dst6 : Reads p [.dst6] = (p.family == .v6) := by
  cases h : p.family <;> simp [Reads, Field.family, h] <;> decide
theorem reads_pair6 : Reads p [.src6, .dst6] = (p.family == .v6) := by
  cases h : p.family <;> simp [Reads, Field.family, h] <;> decide

end holds

/-- `hpol`: no rule after these lets through what these are about. -/
theorem tailnetRules_accept {policy : Verdict} {p : Packet} {packets : List Match}
    {c : List Flow} {l4 q : Nat} (hpol : policy = .accept → packets.all (·.holds p) = false) :
    run policy p (tailnetRules packets c l4 q) = .accept ↔
      (packets.all (·.holds p) = true ∧ p.family = .v6 ∧ p.mark ≠ refusedMark ∧
        ∃ f ∈ c, f.Is p) ∨ policy = .accept := by
  rw [← connected6_has, tailnetRules, run_under]
  split
  · rename_i h
    have hpol : policy ≠ .accept := fun h' => by simp [hpol h'] at h
    rw [run_refuse (by decide), run_refuse (by decide), run_accept, run_refuse (by simp)]
    simp only [List.all_cons, List.all_nil, marked_holds, l4proto_holds, count_holds,
      lookup_holds, run_nil, reads_flow6, hpol, h, Bool.and_true, Bool.bne_false,
      Bool.and_eq_true, beq_iff_eq, and_false, or_false, true_and, Bool.and_eq_false_iff,
      beq_eq_false_iff_ne]
    simp only [flow6, List.map_cons, List.map_nil, Field.load]
    grind
  · rename_i h
    simp [h]

theorem egressRules_accept {policy : Verdict} {p : Packet} {fl : List Field} {src dst : Field}
    {ranges learned any hosts np : Set}
    (hfl : Reads p fl = Reads p [src]) (hd : Reads p [dst] = Reads p [src]) :
    run policy p (egressRules fl src dst ranges learned any hosts np) = .accept ↔
      (isTap p.iif = true ∧ p.oif = uplinkIf ∧ Reads p [src] = true ∧
      (ranges.has (fl.map (·.load p)) = true ∨ learned.has (fl.map (·.load p)) = true ∨
      (np.has [dst.load p] = false ∧ any.has [src.load p, .num p.l4, .num p.dport] = true) ∨
      (p.ct = .established ∧ hosts.has [src.load p, .num p.l4, .num p.dport] = true))) ∨
      policy = .accept := by
  rw [egressRules, run_under]
  split
  · rename_i h
    simp only [List.all_cons, List.all_nil, fromTap_holds, oif_holds, Bool.and_true,
      Bool.and_eq_true, beq_iff_eq] at h
    simp only [run_accept, List.all_cons, List.all_nil, ctState_holds, lookup_holds, run_nil,
      reads_service, hfl, hd, h, Bool.and_true, Bool.bne_false, Bool.bne_true,
      Bool.and_eq_true, Bool.not_eq_true', true_and, List.map_cons, List.map_nil,
      load_l4proto, load_dport, List.contains_cons, List.contains_nil, Bool.or_false, beq_iff_eq]
    grind
  · rename_i h
    simp only [List.all_cons, List.all_nil, fromTap_holds, oif_holds, Bool.and_true,
      Bool.and_eq_true, beq_iff_eq] at h
    grind

theorem egress4_accept {P : Policy} {D : Runtime} {p : Packet} {policy : Verdict}
    (h : WellFormed P p) :
    run policy p (egressRules flow4 .src4 .dst4 P.egress4Set (P.learned4Set D.answers)
        P.egressAny4Set P.hosts4Set nonPublic4Set) = .accept ↔
      (p.family = .v4 ∧ Egress P D p) ∨ policy = .accept := by
  rw [egressRules_accept (src := .src4) (dst := .dst4) (reads_flow4.trans reads_src4.symm) rfl, reads_src4]
  refine or_congr_left ?_
  by_cases hf : p.family = .v4
  · simp only [flow4, List.map_cons, List.map_nil, Field.load, egress4_has h hf, learned4_has,
      egressAny4_has, hosts4_has, ← Bool.not_eq_true, nonPublic4_has h hf, Classical.not_not,
      Egress, hf, Policy.ranges, Policy.any, Family.width, beq_self_eq_true, true_and]
  · simp [hf]

theorem egress6_accept {P : Policy} {D : Runtime} {p : Packet} {policy : Verdict}
    (h : WellFormed P p) :
    run policy p (egressRules flow6 .src6 .dst6 P.egress6Set (P.learned6Set D.answers)
        P.egressAny6Set P.hosts6Set nonPublic6Set) = .accept ↔
      (p.family = .v6 ∧ Egress P D p) ∨ policy = .accept := by
  rw [egressRules_accept (src := .src6) (dst := .dst6) (reads_flow6.trans reads_src6.symm) rfl, reads_src6]
  refine or_congr_left ?_
  by_cases hf : p.family = .v6
  · simp only [flow6, List.map_cons, List.map_nil, Field.load, egress6_has h hf, learned6_has,
      egressAny6_has, hosts6_has, ← Bool.not_eq_true, nonPublic6_has h hf, Classical.not_not,
      Egress, hf, Policy.ranges, Policy.any, Family.width, beq_self_eq_true, true_and]
  · simp [hf]

/-- **Exactly what is forwarded.** Related packets and replies are; otherwise a
packet needs one of the permissions above. -/
theorem forward_accept_iff {P : Policy} {D : Runtime} {p : Packet} (h : WellFormed P p) :
    runForward P D p = .accept ↔
      p.ct = .related ∨ (p.ct = .established ∧ p.reply = true) ∨
      (p.ct ≠ .invalid ∧ (EastWest P p ∨ Tailnet P D p ∨ Egress P D p)) := by
  have hfam : p.family = .v4 ∨ p.family = .v6 := by cases p.family <;> simp
  have hlast : run .drop p [⟨[fromTap, .l4proto 6, .count], .tcpReset⟩,
      ⟨[fromTap, .count], .adminProhibited⟩, ⟨[.count], .drop⟩] ≠ .accept := by
    rw [ne_eq, run_refuse (by decide), run_refuse (by decide), run_refuse (by decide), run_nil]
    simp
  -- What is for the tailnet isn't for the uplink.
  have hup : run (run (run .drop p [⟨[fromTap, .l4proto 6, .count], .tcpReset⟩,
      ⟨[fromTap, .count], .adminProhibited⟩, ⟨[.count], .drop⟩]) p
      (egressRules flow6 .src6 .dst6 P.egress6Set (P.learned6Set D.answers) P.egressAny6Set
        P.hosts6Set nonPublic6Set)) p
      (egressRules flow4 .src4 .dst4 P.egress4Set (P.learned4Set D.answers) P.egressAny4Set
        P.hosts4Set nonPublic4Set) = .accept → isTap p.iif ∧ p.oif ≠ tailnetIf := by
    rw [egress4_accept h, egress6_accept h]
    rintro (h' | h' | h')
    · exact ⟨h'.2.1, by rw [h'.2.2.1]; decide⟩
    · exact ⟨h'.2.1, by rw [h'.2.2.1]; decide⟩
    · exact absurd h' hlast
  simp only [runForward, forward, run_append]
  rw [run_accept, run_accept, run_refuse (by decide), run_accept, run_accept, run_nil,
    tailnetRules_accept, tailnetRules_accept, egress4_accept h, egress6_accept h]
  · simp only [hlast, List.all_cons, List.all_nil, ctState_holds, lookup_holds, fromTap_holds,
      toTap_holds, iif_holds, oif_holds, reads_flow6, reads_pair6, reads_dst6, Bool.and_true,
      Bool.bne_false, Bool.and_eq_true, beq_iff_eq, List.contains_cons, List.contains_nil,
      Bool.or_false, beq_eq_false_iff_ne]
    simp only [flow6, List.map_cons, List.map_nil, Field.load, allow6_has, allowAny6_has,
      tailnet6_has, ipv6_holds, ctReply_holds, beq_iff_eq]
    unfold EastWest Tailnet
    clear hup hlast
    generalize (∃ f ∈ P.allow, f.Is p) = A, (∃ f ∈ D.connected, f.Is p) = C, Egress P D p = E
    rcases hfam with hf | hf <;> simp only [hf, reduceCtorEq, false_and, and_false, true_and,
      false_or, or_false, ne_eq] <;> grind (splits := 20)
  · intro h'
    simp [oif_holds, (hup h').2]
  · intro h'
    have hi : isTap p.iif = true := by
      rw [tailnetRules_accept (fun h' => by simp [oif_holds, (hup h').2])] at h'
      rcases h' with h' | h'
      · have := h'.1
        simp only [List.all_cons, fromTap_holds, Bool.and_eq_true] at this
        exact this.1
      · exact (hup h').1
    simp [iif_holds, tap_ne_tailnet hi]

/-! ## What follows -/

section consequences
variable {P : Policy} {D : Runtime} {p : Packet}

/-- **Deny by default.** An empty policy forwards nothing that opens a
connection. -/
theorem forward_empty (hct : p.ct = .new) (hd : p.dst < 2 ^ Family.width p.family) :
    runForward {} {} p ≠ .accept := by
  rw [ne_eq, forward_accept_iff ⟨hd, by simp, by simp⟩]
  have : ∀ f, (({} : Policy).ranges f = []) ∧ (({} : Policy).any f = []) := by
    intro f; cases f <;> exact ⟨rfl, rfl⟩
  simp [hct, EastWest, Tailnet, Egress, Learned, HasHostRule, this]

/-- Between instances only what the policy lists goes, and only over IPv6. -/
theorem forward_east_west (h : WellFormed P p) (hct : p.ct = .new) (hi : isTap p.iif)
    (ho : isTap p.oif) : runForward P D p = .accept ↔ EastWest P p := by
  rw [forward_accept_iff h]
  simp [hct, Tailnet, Egress, tap_ne_tailnet hi, tap_ne_tailnet ho, tap_ne_uplink ho]

/-- **New egress to an address that isn't public needs a rule for a range with
that address in it.** Neither `*` nor a hostname opens a path there: `hlearned`
is what `public_addresses` sees to. -/
theorem forward_not_public (h : WellFormed P p) (hct : p.ct = .new)
    (ho : p.oif = uplinkIf) (hp : ¬ Public p.family p.dst)
    (hlearned : ∀ a ∈ D.answers, Public a.family a.dst)
    (hacc : runForward P D p = .accept) :
    ∃ r ∈ P.ranges p.family, r.Is (Family.width p.family) p := by
  rw [forward_accept_iff h] at hacc
  have hne : ¬ isTap p.oif := by rw [ho]; decide
  have hnt : p.oif ≠ tailnetIf := by rw [ho]; decide
  simp only [hct, EastWest, Tailnet, hne, hnt, Egress, hp, reduceCtorEq, false_and, and_false,
    false_or, or_false, ne_eq, not_false_eq_true, true_and] at hacc
  rcases hacc with ⟨_, _, hr | ⟨a, ha, _, hf, flow, hflow, hdst⟩⟩
  · exact hr
  · -- The answer's address is the packet's.
    have : flow.dst = a.dst := by
      unfold Policy.answerFlows at hflow
      split at hflow
      · simp at hflow
      · simp only at hflow
        split at hflow
        · simp at hflow
        · obtain ⟨_, _, rfl⟩ := List.mem_map.mp hflow
          rfl
    exact absurd (by rw [hdst.2.1, this, ← hf]; exact hlearned a ha) hp

/-- **Ending access ends connections.** What the side that opened a connection
sends is allowed as if it opened one now, unless the instance has a hostname rule
for the port. -/
theorem forward_established (h : WellFormed P p) (hct : p.ct = .established)
    (hr : p.reply = false) (hh : ¬ HasHostRule P p.family p) :
    runForward P D p = .accept ↔ runForward P D { p with ct := .new } = .accept := by
  have h' : WellFormed P { p with ct := .new } := ⟨h.dst, h.egress, h.egress6⟩
  have he : Egress P D { p with ct := .new } ↔ Egress P D p :=
    and_congr_right fun _ => and_congr_right fun _ => or_congr_right <| or_congr_right <|
      or_congr_right ⟨fun h => (nomatch h.1), fun h => absurd h.2 hh⟩
  rw [forward_accept_iff h, forward_accept_iff h', he]
  simp only [hct, hr]
  simp only [reduceCtorEq, false_or, and_false, Bool.false_eq_true, ne_eq,
    not_false_eq_true, true_and]
  rfl

end consequences

/-! ## Anti-spoofing -/

/-- `ICMPv6` neighbor discovery. -/
def Ndp (p : Packet) : Prop := p.family = .v6 ∧ p.l4 = 58 ∧ p.icmpType ∈ ndpTypes

theorem prerouting_accept_iff {P : Policy} {p : Packet} (hi : isTap p.iif) :
    runPrerouting P p = .accept ↔ Ndp p ∨
      (p.family = .v4 ∧ ∃ e ∈ P.endpoints, e.tap = p.iif ∧ e.ip = p.src) ∨
      (p.family = .v6 ∧ ∃ e ∈ P.endpoints, e.tap = p.iif ∧ e.ip6 = some p.src) := by
  rw [← endpoints_has, ← endpoints6_has, runPrerouting, prerouting, run_accept,
    run_refuse (by decide), run_refuse (by decide), run_nil]
  have hndp : (Match.icmp6TypeIn ndpSet).holds p = true ↔ Ndp p := by
    simp only [icmp6TypeIn_holds, ndpSet, numbers_has, Bool.and_eq_true, beq_iff_eq, Ndp, and_assoc]
  have r4 : Reads p [.iif, .src4] = (p.family == .v4) := by
    cases h : p.family <;> simp [Reads, Field.family, h] <;> decide
  have r6 : Reads p [.iif, .src6] = (p.family == .v6) := by
    cases h : p.family <;> simp [Reads, Field.family, h] <;> decide
  simp only [List.all_cons, List.all_nil, fromTap_holds, hi, lookup_holds, r4, r6, Bool.true_and,
    Bool.and_true, hndp, List.map_cons, List.map_nil, load_iif, load_src4, load_src6,
    ethertypeIpv4_holds]
  cases h : p.family <;> simp

/-- **An instance's packets carry its own address**, but for neighbor
discovery. -/
theorem prerouting_source {P : Policy} {p : Packet} (hi : isTap p.iif) (hn : ¬ Ndp p)
    (h : runPrerouting P p = .accept) :
    ∃ e ∈ P.endpoints, e.tap = p.iif ∧
      match p.family with
      | .v4 => e.ip = p.src
      | .v6 => e.ip6 = some p.src := by
  rcases (prerouting_accept_iff hi).mp h with h | ⟨hf, h⟩ | ⟨hf, h⟩
  · exact absurd h hn
  · simpa [hf] using h
  · simpa [hf] using h

/-- **Finding: neighbor discovery goes anywhere, from anyone.** Such packets skip
the source check, and `allow_any6` goes by source address: an instance of any
project can send them, with any content after the type, to an instance `b` as if
from an instance `a` that may reach `b` on any port. Forwarding lowers their hop
limit below the 255 that receivers require, so they do nothing as neighbor
discovery, but they do arrive. -/
theorem ndp_spoofing {P : Policy} {D : Runtime} {p : Packet} (hwf : WellFormed P p)
    (hi : isTap p.iif) (ho : isTap p.oif) (hn : Ndp p) (hct : p.ct ≠ .invalid)
    (h : (p.src, p.dst) ∈ P.allowAny) :
    runPrerouting P p = .accept ∧ runForward P D p = .accept :=
  ⟨(prerouting_accept_iff hi).mpr (.inl hn),
    (forward_accept_iff hwf).mpr (.inr (.inr ⟨hct, .inl ⟨hi, ho, hn.1, .inr h⟩⟩))⟩

/-! ## Traffic to the daemon -/

/-- **What an instance may ask of the daemon**: the metadata service, S3 if it
has a grant, DNS, and answers to its pings and neighbor discovery. -/
theorem input_accept_iff {P : Policy} {p : Packet} (hi : isTap p.iif) (hct : p.ct = .new) :
    runInput P p = .accept ↔
      (p.family = .v4 ∧ p.l4 = 6 ∧ p.dport = 80 ∧
        (p.dst = metadataIp ∨ (p.dst = s3Ip ∧ p.src ∈ P.s3Clients))) ∨
      (p.family = .v4 ∧ p.dst ≠ metadataIp ∧ p.dst ≠ s3Ip ∧ (p.l4 = 6 ∨ p.l4 = 17) ∧
        p.dport = 53) ∨
      (p.family = .v4 ∧ p.l4 = 1 ∧ p.icmpType = 8) ∨
      (p.family = .v6 ∧ p.l4 = 58 ∧ (p.icmpType = 128 ∨ p.icmpType ∈ ndpTypes)) := by
  have hts : (p.iif == tailnetIf) = false := by simpa using tap_ne_tailnet hi
  have hnot : (Match.iif (.notPre tapPrefix)).holds p = false := by
    simp only [Match.holds, Interface.holds, Bool.not_eq_false']; exact hi
  have r4 : Reads p [.dst4] = (p.family == .v4) := by
    cases h : p.family <;> simp [Reads, Field.family, h] <;> decide
  have rl : Reads p [.l4proto] = true := rfl
  have hl4 {id} : (tcpUdpSet id).has [.num p.l4] = true ↔ p.l4 = 6 ∨ p.l4 = 17 := by
    simp [tcpUdpSet, numbers_has]
  have hsv : servicesSet.has [.num p.dst] = true ↔ p.dst = metadataIp ∨ p.dst = s3Ip := by
    simp [servicesSet, numbers_has]
  have hic : icmp6Set.has [.num p.icmpType] = true ↔ p.icmpType = 128 ∨ p.icmpType ∈ ndpTypes := by
    simp [icmp6Set, numbers_has]
  rw [runInput, input, run_accept, run_accept, run_accept, run_refuse (by decide), run_accept,
    run_accept, run_accept, run_accept, run_accept, run_accept, run_accept,
    run_refuse (by decide), run_nil]
  simp only [List.all_cons, List.all_nil, iif_holds, hts, Bool.false_and, hnot, ctState_holds, hct,
    lookup_holds, reads_src4, r4, rl, List.map_cons, List.map_nil, load_src4, load_dst4,
    load_l4proto, count_holds, l4proto_holds, dport_holds, dest4_holds, icmpEchoRequest_holds,
    icmp6TypeIn_holds, Bool.bne_false, Bool.bne_true, Bool.and_true, Bool.true_and, Bool.and_eq_true,
    beq_iff_eq, Bool.not_eq_true', ← Bool.not_eq_true, hl4, hsv, hic, s3Clients_has]
  cases p.family <;> simp <;> grind

end Ownlab.Firewall
