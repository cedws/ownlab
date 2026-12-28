import Ownlab.Ipam
import Ownlab.Limiter
import Ownlab.Policy
import Ownlab.Small
import Ownlab.Wire

/-!
# Test vectors

Runs the model on made-up inputs and writes what it says to the `testdata`
directories of the crates, where `cargo test` has the Rust code do the same. The
inputs are always the same ones, so the files only change with the model.

Run it with `just prove`, or in `proofs/`: `lake env lean --run Vectors.lean`.
-/

open Ownlab Nft Firewall

deriving instance Inhabited for Family, Proto, Policy.Access

/-! ## Making things up -/

abbrev Gen := StateM UInt64

/-- A number below `n`. -/
def below (n : Nat) : Gen Nat := do
  let s := (← get) * 6364136223846793005 + 1442695040888963407
  set s
  return (s >>> 33).toNat % n

def pick [Inhabited α] (l : List α) : Gen α := return l[← below l.length]!

def chance (percent : Nat) : Gen Bool := return (← below 100) < percent

def times (n : Nat) (g : Gen α) : Gen (List α) := (List.range n).mapM fun _ => g

def upTo (n : Nat) (g : Gen α) : Gen (List α) := do times (← below (n + 1)) g

/-! ## Writing them down -/

def ip4Text (a : Nat) : String :=
  ".".intercalate <| [24, 16, 8, 0].map fun s => toString (a >>> s % 256)

def hex (n : Nat) : String := String.ofList (Nat.toDigits 16 n)

def ip6Text (a : Nat) : String :=
  ":".intercalate <| (List.range 8).reverse.map fun i => hex (a >>> (16 * i) % 65536)

def netText (w : Nat) (p : Cidr) : String :=
  let a := p.lo w
  s!"{if w == 32 then ip4Text a else ip6Text a}/{p.length}"

def protoText : Proto → String
  | .tcp => "tcp"
  | .udp => "udp"

def chars (s : List Char) : String := String.ofList s

def header (what : String) : String :=
  s!"# {what}\n# Written by `just prove`, from proofs/Vectors.lean. Don't edit.\n"

/-! ## Addresses to choose from -/

def src4s : List Nat := (List.range 6).map fun i => ip4 10 80 (i % 2) (2 + i)
def src6s : List Nat := (List.range 6).map fun i => ip6 0xfd12 0x3456 0x789a (1 + i % 2) 0 0 0 (2 + i)
def ports : List Nat := [53, 80, 443, 5432, 65535]

def proto : Gen Proto := pick [.tcp, .udp]

/-- Ranges around the edges of the non-public ones, and anywhere. -/
def range4 : Gen Cidr := do
  let a ← pick [ip4 0 0 0 0, ip4 10 1 2 3, ip4 100 0 0 0, ip4 100 64 0 0, ip4 127 0 0 1,
    ip4 169 254 169 254, ip4 172 0 0 0, ip4 172 31 255 255, ip4 192 0 0 0, ip4 192 168 64 0,
    ip4 198 18 0 0, ip4 224 0 0 1, ip4 255 255 255 255, ip4 1 2 3 4, ip4 203 0 113 9,
    (← below (2 ^ 31)) * 2 + 1]
  return Cidr.ofNat 32 a (← below 33)

def range6 : Gen Cidr := do
  let a ← pick [0, 1, ip6 0 0 0 0 0 0xffff 0x0a00 1, ip6 0x2001 0xdb8 0 0 0 0 0 1,
    ip6 0x2606 0x4700 0 0 0 0 0 0x1111, ip6 0xfd12 0x3456 0x789a 1 0 0 0 2, ip6 0xfe80 0 0 0 0 0 0 1,
    ip6 0xff02 0 0 0 0 0 0 1, ip6 0x2002 0xc0a8 0x101 0 0 0 0 1, 2 ^ 128 - 1]
  return Cidr.ofNat 128 a (← below 129)

/-! ## The firewall -/

def patterns : List String :=
  ["example.com", "*.example.com", "API.example.com", "*.Example.com.", "example.org", "*.com"]
def names : List String :=
  ["example.com", "api.example.com", "a.b.example.com", "example.org", "notexample.com", "com"]

def endpoint (i : Nat) : Gen Endpoint := do
  let ip6 := if ← chance 85 then some src6s[i]! else none
  return ⟨tapPrefix ++ (toString (i + 100)).toList, src4s[i]!, ip6⟩

def flow6 : Gen Flow := return ⟨← pick src6s, ← pick src6s, ← proto, ← pick ports⟩

/-- With ranges around and within the first one. -/
def nested (ranges : List Range) : Gen (List Range) := do
  let r :: _ := ranges | return []
  let more ← upTo 3 do
    let net := r.net.take (← below (r.net.length + 1)) ++ (← upTo 2 (chance 50))
    return { r with net := net.take 32 }
  return ranges.take 1 ++ more ++ ranges.drop 1

def policy : Gen Firewall.Policy := do
  let range (srcs : List Nat) (net : Gen Cidr) : Gen Range :=
    return ⟨← pick srcs, ← net, ← proto, ← pick ports⟩
  let service (srcs : List Nat) : Gen Service := return ⟨← pick srcs, ← proto, ← pick ports⟩
  return {
    endpoints := ← (List.range (← below 7)).mapM endpoint
    allow := ← upTo 4 flow6
    allowAny := ← upTo 3 (return (← pick src6s, ← pick src6s))
    egress := ← nested (← upTo 4 (range src4s range4))
    egressAny := ← upTo 3 (service src4s)
    egress6 := ← nested (← upTo 4 (range src6s range6))
    egressAny6 := ← upTo 3 (service src6s)
    hosts := ← upTo 5 (return ⟨← pick src4s, (← pick patterns).toList, ← proto, ← pick ports⟩)
    s3Clients := ← upTo 2 (pick src4s)
    tailnet := ← upTo 2 (pick src6s) }

def answer : Gen Answer := do
  let family ← pick [Family.v4, .v6]
  let dst ← match family with
    | .v4 => pick [ip4 1 1 1 1, ip4 8 8 8 8, ip4 93 184 216 34]
    | .v6 => pick [ip6 0x2606 0x4700 0 0 0 0 0 0x1111, ip6 0x2a00 1 2 3 4 5 6 7]
  return ⟨← pick src4s, family, dst, (← pick names).toList, (← pick [0, 1, 1000, 330000])⟩

def firewallCase (i : Nat) : Gen String := do
  let mut P ← if i == 0 then pure {} else policy
  -- Answers are in a map: one for an instance, address, and name.
  let mut answers ← if i == 0 then pure [] else upTo 6 answer
  -- Names with the same address that one rule allows: the last to expire counts.
  if let a :: _ := answers then
    if ← chance 60 then
      P := { P with hosts := P.hosts ++ [⟨a.src, "*.com".toList, ← proto, ← pick ports⟩] }
      let more ← times 3 (return { a with name := (← pick names).toList, left := 1000 * (← below 300) })
      answers := answers ++ more
  answers := answers.foldl (init := []) fun as a =>
    if as.any fun b => (b.src, b.family, b.dst, b.name) == (a.src, a.family, a.dst, a.name)
    then as else as ++ [a]
  let flow (ip : Nat → String) (f : Flow) :=
    s!"{ip f.src} {ip f.dst} {protoText f.proto} {f.port}"
  let service (ip : Nat → String) (s : Service) := s!"{ip s.src} {protoText s.proto} {s.port}"
  let range (w : Nat) (ip : Nat → String) (r : Range) :=
    s!"{ip r.src} {netText w r.net} {protoText r.proto} {r.port}"
  let lines := [s!"case {i}"] ++
    P.endpoints.map (fun e => s!"endpoint {chars e.tap} {ip4Text e.ip} {(e.ip6.map ip6Text).getD "-"}") ++
    P.allow.map (s!"allow {flow ip6Text ·}") ++
    P.allowAny.map (fun (a, b) => s!"allow_any {ip6Text a} {ip6Text b}") ++
    P.egress.map (s!"egress {range 32 ip4Text ·}") ++
    P.egressAny.map (s!"egress_any {service ip4Text ·}") ++
    P.egress6.map (s!"egress6 {range 128 ip6Text ·}") ++
    P.egressAny6.map (s!"egress_any6 {service ip6Text ·}") ++
    P.hosts.map (fun h => s!"host {ip4Text h.src} {chars h.pattern} {protoText h.proto} {h.port}") ++
    P.s3Clients.map (s!"s3_client {ip4Text ·}") ++
    P.tailnet.map (s!"tailnet {ip6Text ·}") ++
    answers.map (fun a =>
      let dst := match a.family with | .v4 => ip4Text a.dst | .v6 => ip6Text a.dst
      s!"learned {ip4Text a.src} {dst} {chars a.name} {a.left}") ++
    ["messages " ++ " ".intercalate ((Wire.batch P { answers }).map fun m =>
      hex (Wire.hash m).toNat)]
  return "\n".intercalate lines ++ "\n"

/-! ## The rest of ownlab-net -/

def list (f : α → String) (l : List α) : String := " ".intercalate (l.map f)

def opt (f : α → String) (o : Option α) : String := (o.map f).getD "-"

def netCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 60 do
    let r ← range4
    out := out ++ [s!"public_part {netText 32 r} = {list (netText 32) (Cidr.publicPart nonPublic 32 r)}"]
  out := out ++ [s!"public_part 0.0.0.0/0 = {list (netText 32) (Cidr.publicPart nonPublic 32 [])}"]
  for _ in List.range 30 do
    let r ← range6
    -- The parts of a short prefix are many; one of them is below.
    let r := if r.length < 4 then r ++ List.replicate 6 false else r
    out := out ++ [s!"public_part6 {netText 128 r} = {list (netText 128) (Cidr.publicPart nonPublic6 128 r)}"]
  out := out ++ [s!"public_part6 {netText 128 []} = {list (netText 128) (Cidr.publicPart nonPublic6 128 [])}"]
  for p in patterns ++ ["*.", "*", ""] do
    for n in names ++ [".example.com", ""] do
      -- `-` is the empty string.
      let text (s : String) := if s.isEmpty then "-" else s
      out := out ++ [s!"host_matches {text p} {text n} = {hostMatches p.toList n.toList}"]
  for _ in List.range 60 do
    let len ← pick [24, 26, 28, 29, 30, 31, 32]
    let size := Ipam.size len
    let base := (ip4 10 80 0 0) + (← below 8) * size
    let gone ← pick [0, size / 2, size - 1, size]
    let used := (List.range gone).map (base + ·) ++ (← upTo 3 (return base + (← below size)))
    let used := if used.length > 40 then used.take 40 else used
    out := out ++ [s!"allocate {netText 32 (Cidr.ofNat 32 base len)} {list ip4Text used} = {opt ip4Text (Ipam.allocate base len used)}"]
  for len in List.range 33 do
    out := out ++ [s!"capacity {netText 32 (Cidr.ofNat 32 (ip4 10 0 0 0) len)} = {Ipam.capacity len}"]
  let pool := Cidr.ofNat 32 (ip4 10 80 0 0) 12
  for _ in List.range 30 do
    let taken ← upTo 6 do
      let len ← pick [14, 16, 20, 22, 23, 24, 24, 24, 25, 29]
      return Cidr.ofNat 32 (ip4 10 80 (← below 8) (← below 256)) len
    out := out ++ [s!"allocate_subnet {list (netText 32) taken} = {opt (netText 32) (Ipam.allocateSubnet pool taken)}"]
  for _ in List.range 30 do
    let len ← pick [48, 56, 60, 62, 63]
    let prefix6 := ip6 0xfd12 0x3456 0x789a 0 0 0 0 0
    let taken ← upTo 6 do
      return Cidr.ofNat 128 (prefix6 + (← below 6) * 2 ^ 64) (← pick [62, 63, 64, 64, 64, 80])
    out := out ++ [s!"allocate_subnet6 {netText 128 (Cidr.ofNat 128 prefix6 len)} {list (netText 128) taken} = {opt (netText 128) (Ipam.allocateSubnet6 (Cidr.ofNat 128 prefix6 len) taken)}"]
  for _ in List.range 20 do
    let len ← pick [16, 24, 29]
    let base := ip4 10 80 0 0
    let ip := base + (← below (Ipam.size len))
    let net6 := ip6 0xfd12 0x3456 0x789a (← below 65536) 0 0 0 0
    out := out ++ [s!"address6 {netText 128 (Cidr.ofNat 128 net6 64)} {netText 32 (Cidr.ofNat 32 base len)} {ip4Text ip} = {ip6Text (Ipam.address6 net6 base ip)}"]
  return "\n".intercalate out ++ "\n"

/-- Slots taken and dropped, with the number of clients that have any after. -/
def limiterCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 12 do
    let limit := 1 + (← below 9)
    let perClient := 1 + (← below 3)
    out := out ++ [s!"limiter {limit} {perClient}"]
    let mut m : Limiter.Counts Nat := []
    let mut slots : List Nat := []
    for _ in List.range 20 do
      let c ← below 4
      if (← chance 65) || !slots.contains c then
        match Limiter.acquire limit perClient m c with
        | some m' => m := m'; slots := c :: slots; out := out ++ [s!"acquire {c} = true {m.length}"]
        | none => out := out ++ [s!"acquire {c} = false {m.length}"]
      else
        m := Limiter.release m c
        slots := slots.erase c
        out := out ++ [s!"drop {c} = {m.length}"]
  return "\n".intercalate out ++ "\n"

/-! ## ownlab-nft's sets of ranges -/

def rangesCases : Gen String := do
  let case (w : Nat) (nets : List Cidr) : String :=
    let bs := Ranges.elements (2 ^ w - 1) (nets.map fun n => (n.lo w, n.hi w))
    let ip := if w == 32 then ip4Text else ip6Text
    " ".intercalate (nets.map (netText w)) ++ " = " ++
      " ".intercalate (bs.map fun (a, e) => (if e then "end:" else "start:") ++ ip a)
  let v4 ← times 40 (return "ranges " ++ case 32 (← upTo 8 range4))
  let v6 ← times 40 (return "ranges6 " ++ case 128 (← upTo 8 range6))
  -- Adjacent ones, which merge.
  let adjacent ← times 20 do
    return "ranges " ++ case 32 (← times 6 (return Cidr.ofNat 32 (ip4 1 2 3 (16 * (← below 16))) 28))
  return "\n".intercalate (v4 ++ v6 ++ adjacent) ++ "\n"

/-! ## Policies -/

def workloads : List String := ["api", "cache", "db", "web", "worker"]
def targets : List String :=
  ["api.stripe.com:443/tcp", "*.docker.io:443/tcp", "10.0.0.0/8:5432/tcp", "*:53/udp",
   "[2606:4700::/32]:443/tcp"]

def policyCase (i : Nat) : Gen String := do
  let name := pick ("ghost" :: workloads)
  let group : Gen Policy.Group := do
    if ← chance 20 then return .all
    let ns ← times (1 + (← below 3)) name
    return .names ns.eraseDups
  let rule : Gen Policy.Rule := do
    let src ← group
    match ← below 5 with
    | 0 => return ⟨src, .internet (← times (1 + (← below 3)) (pick targets)), false⟩
    | 1 => return ⟨src, .bucket (← pick ["uploads", "backups"]) (← pick [.read, .write, .readWrite]), false⟩
    | _ => return ⟨src, .group (← group) (← upTo 2 (return ⟨← pick ports, ← proto⟩)), ← chance 30⟩
  let rules ← upTo 7 rule
  let eps := workloads.take (1 + (← below 5))
  let access : Policy.Access → String
    | .read => "read"
    | .write => "write"
    | .readWrite => "read-write"
  let groupText : Policy.Group → String
    | .all => "*"
    | .names ns => "{" ++ ", ".intercalate ns ++ "}"
  let port (p : Policy.Port) := s!"{p.port}/{protoText p.proto}"
  let ruleText (r : Policy.Rule) : String :=
    let dst := match r.dst with
      | .group g ps => groupText g ++ if ps.isEmpty then "" else ":" ++ ", ".intercalate (ps.map port)
      | .internet ts => "internet: " ++ ", ".intercalate ts
      | .bucket b a => s!"bucket:{b} ({access a})"
    s!"rule {groupText r.src} {if r.both then "<->" else "->"} {dst}"
  let expected := eps.flatMap fun a =>
    let e := Policy.effective rules eps a
    e.flows.map (fun f => s!"flow {a} {f.to} {(f.port.map port).getD "any"}") ++
    e.egress.map (s!"egress {a} {·}") ++
    e.buckets.map fun g => s!"bucket {a} {g.bucket} {access g.access}"
  return "\n".intercalate ([s!"case {i}", s!"endpoints {" ".intercalate eps}"] ++
    rules.map ruleText ++ expected) ++ "\n"

def sizeCases : Gen String := do
  let some' ← times 60 do
    let unit ← pick (1 :: units.map (·.2))
    return (1 + (← below 5000)) * unit
  let line (n : Nat) := let (k, name, _) := exact n; s!"{n} = {k}{name}\n"
  return String.join (([0, 1, 1000, 1024, 1500000000, 2 ^ 63, 2 ^ 64 - 1] ++ some').map line)

def nameCases : Gen String := do
  let fixed := ["a", "api", "db-1", "-x", "x-", "1db", "Api", "a_b", "a.b", "a/b", "a--b",
    String.ofList (List.replicate 63 'a'), String.ofList (List.replicate 64 'a')]
  let random ← times 60 do
    return String.ofList (← times (1 + (← below 5)) (pick "ab19-zAZ_`{/:@".toList))
  return String.join ((fixed ++ random).map fun n => s!"{n} = {validName n.toList}\n")

def main : IO Unit := do
  let write (path what : String) (seed : UInt64) (g : Gen String) : IO Unit := do
    let dir := s!"../crates/{path}/testdata"
    IO.FS.createDirAll dir
    IO.FS.writeFile s!"{dir}/{what}.txt" (header s!"Test vectors: {what}" ++ (g.run' seed).run)
  let cases (n : Nat) (g : Nat → Gen String) : Gen String :=
    return String.join (← (List.range n).mapM g)
  write "ownlab-net" "firewall" 1 (cases 40 firewallCase)
  write "ownlab-net" "net" 2 netCases
  write "ownlab-net" "limiter" 3 limiterCases
  write "ownlab-nft" "ranges" 4 rangesCases
  write "ownlab-api" "policy" 5 (cases 60 policyCase)
  write "ownlab-api" "size" 6 sizeCases
  write "ownlab-api" "name" 7 nameCases
  write "ownlab-sched" "backoff" 8
    (return String.join ((List.range 12 ++ [31, 32, 63, 64, 4294967295]).map fun n =>
      s!"{n} = {backoff n}\n"))
