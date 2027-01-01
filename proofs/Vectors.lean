import Ownlab.Apply
import Ownlab.Buckets
import Ownlab.Chunked
import Ownlab.Clients
import Ownlab.CloudInit
import Ownlab.Daemon
import Ownlab.Dns
import Ownlab.Grants
import Ownlab.Images
import Ownlab.Ipam
import Ownlab.Layers
import Ownlab.Learned
import Ownlab.Limiter
import Ownlab.Listeners
import Ownlab.Policy
import Ownlab.PolicyText
import Ownlab.Listing
import Ownlab.Published
import Ownlab.Names
import Ownlab.Mountpoints
import Ownlab.Guest
import Ownlab.Modules
import Ownlab.Life
import Ownlab.Follow
import Ownlab.Flows
import Ownlab.Requests
import Ownlab.Client
import Ownlab.Startup
import Ownlab.Edges
import Ownlab.Sleep
import Ownlab.Metadata
import Ownlab.Disks
import Ownlab.Endings
import Ownlab.Logs
import Ownlab.Serve
import Ownlab.Tokens
import Ownlab.Mounts
import Ownlab.RepoNames
import Ownlab.SignIn
import Ownlab.Uplink
import Ownlab.Upkeep
import Ownlab.Vmm
import Ownlab.Sigv4
import Ownlab.Storage
import Ownlab.Store
import Ownlab.Reconcile
import Ownlab.Registry
import Ownlab.Renewal
import Ownlab.Resize
import Ownlab.Small
import Ownlab.Snapshots
import Ownlab.Tailnet
import Ownlab.Trash
import Ownlab.Wire

/-!
# Test vectors

Runs the model on made-up inputs and writes what it says to the `testdata`
directories of the crates, where `cargo test` has the Rust code do the same. The
inputs are always the same ones, so the files only change with the model.

Run it with `just prove`, or in `proofs/`: `lake env lean --run Vectors.lean`.
-/

open Ownlab Nft Firewall

deriving instance Inhabited for Serve.Mode, Clients.Url, Registry.Pattern, Registry.Op, Family, Proto, Policy.Access, Reconcile.Restart, Upkeep.Status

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

def policyLines (P : Firewall.Policy) : List String :=
  let flow (ip : Nat → String) (f : Flow) :=
    s!"{ip f.src} {ip f.dst} {protoText f.proto} {f.port}"
  let service (ip : Nat → String) (s : Service) := s!"{ip s.src} {protoText s.proto} {s.port}"
  let range (w : Nat) (ip : Nat → String) (r : Range) :=
    s!"{ip r.src} {netText w r.net} {protoText r.proto} {r.port}"
  P.endpoints.map (fun e => s!"endpoint {chars e.tap} {ip4Text e.ip} {(e.ip6.map ip6Text).getD "-"}") ++
    P.allow.map (s!"allow {flow ip6Text ·}") ++
    P.allowAny.map (fun (a, b) => s!"allow_any {ip6Text a} {ip6Text b}") ++
    P.egress.map (s!"egress {range 32 ip4Text ·}") ++
    P.egressAny.map (s!"egress_any {service ip4Text ·}") ++
    P.egress6.map (s!"egress6 {range 128 ip6Text ·}") ++
    P.egressAny6.map (s!"egress_any6 {service ip6Text ·}") ++
    P.hosts.map (fun h => s!"host {ip4Text h.src} {chars h.pattern} {protoText h.proto} {h.port}") ++
    P.s3Clients.map (s!"s3_client {ip4Text ·}") ++
    P.tailnet.map (s!"tailnet {ip6Text ·}")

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
  let lines := [s!"case {i}"] ++ policyLines P ++
    answers.map (fun a =>
      let dst := match a.family with | .v4 => ip4Text a.dst | .v6 => ip6Text a.dst
      s!"learned {ip4Text a.src} {dst} {chars a.name} {a.left}") ++
    ["messages " ++ " ".intercalate ((Wire.batch P { answers }).map fun m =>
      hex (Wire.hash m).toNat)]
  return "\n".intercalate lines ++ "\n"

/-! ## The rest of ownlab-net -/

def list (f : α → String) (l : List α) : String := " ".intercalate (l.map f)

def opt (f : α → String) (o : Option α) : String := (o.map f).getD "-"

def commas (l : List String) : String := if l.isEmpty then "none" else ",".intercalate l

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
  for i in List.range 60 do
    let ip4 ← range4
    let ip6 ← range6
    -- Also the ends of the non-public ranges, and just outside them.
    let edge (w : Nat) (nets : List Cidr) : Nat :=
      let n := nets[i % nets.length]!
      let ends := [n.lo w, n.hi w, n.lo w - 1, (n.hi w + 1) % 2 ^ w]
      ends[i / nets.length % 4]!
    for a in [ip4.lo 32, edge 32 nonPublic] do
      out := out ++ [s!"is_public {ip4Text a} = {decide (Public .v4 a)}"]
    for a in [ip6.lo 128, edge 128 nonPublic6] do
      out := out ++ [s!"is_public {ip6Text a} = {decide (Public .v6 a)}"]
  for _ in List.range 40 do
    let base := ip4 10 80 (← below 3) 0
    let net (k : Nat) := ip6 0xfd12 0x3456 0x789a k 0 0 0 0
    let net6 ← pick [none, some (net 1), some (net 1), some (net 2)]
    let live ← upTo 5 do
      let ip := ip4 10 80 (← below 3) (2 + (← below 4))
      let ip6 ← pick [none, some (net 1 + 2 + (← below 6)), some (net 2 + 2 + (← below 6)),
        some (net 1 + 2 ^ 32 + 5), some (net 1 + 2 ^ 32 - 5)]
      return (ip, ip6)
    let live' := live.map fun (a, b) => s!"{ip4Text a}/{opt ip6Text b}"
    let net6' := opt (fun a => netText 128 (Cidr.ofNat 128 a 64)) net6
    out := out ++ [s!"used {netText 32 (Cidr.ofNat 32 base 24)} {net6'} {list id live'} = {list ip4Text (Ipam.used base net6 live)}"]
  return "\n".intercalate out ++ "\n"

/-- What is remembered of answers as time goes by. -/
def learnedCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 15 do
    let limit : Learned.Limits := ⟨1 + (← below 5), 2 + (← below 6)⟩
    out := out ++ [s!"limit {limit.own} {limit.all} ="]
    let mut known : List Learned.Entry := []
    let mut now := 0
    for _ in List.range 15 do
      now := now + (← pick [1, 500, 20000, 95000, 3600000]) + (← below 1000)
      let mut op := ""
      if ← chance 75 then
        let records ← upTo 4 do
          let family ← pick [Family.v4, .v6]
          let dst ← match family with
            | .v4 => pick [ip4 1 1 1 1, ip4 8 8 8 8, ip4 93 184 216 34, ip4 10 1 2 3, ip4 100 100 1 1]
            | .v6 => pick [ip6 0x2606 0x4700 0 0 0 0 0 0x1111, ip6 0xfd7a 0 0 0 0 0 0 1,
                ip6 0 0 0 0 0 0xffff 0x0a00 1]
          return (⟨family, dst, 61 + (← below 5000)⟩ : Learned.Record)
        -- Lifetimes that are too short or too long: one at most, so no two
        -- answers expire at once.
        let records ← if ← chance 30 then do
            let ttl ← pick [0, 59, 60, 86400, 86401, 2 ^ 32 - 1]
            pure <| match records with
              | r :: rs => { r with ttl } :: rs
              | [] => []
          else pure records
        let v : Learned.Event := ⟨now, ← pick (src4s.take 2), (← pick (names.take 3)).toList, records⟩
        let own ← if ← chance 30 then pure (src4s.take 2) else pure [v.src]
        known := Learned.learn limit own.contains v known
        op := s!"learn {now} {ip4Text v.src} {chars v.name} {",".intercalate (own.map ip4Text)} " ++ list (fun r : Learned.Record =>
          s!"{if r.family == .v4 then ip4Text r.dst else ip6Text r.dst},{r.ttl}") records
      else
        let srcs := src4s.take (← below 3)
        known := Learned.forget now srcs known
        op := s!"forget {now} {list ip4Text srcs}"
      out := out ++ [s!"{op} = " ++ list (fun e : Learned.Entry =>
        s!"{ip4Text e.src},{if e.family == .v4 then ip4Text e.dst else ip6Text e.dst},{chars e.name},{e.expires}") known]
  return "\n".intercalate out ++ "\n"

/-- Slots taken and dropped, with the numbers of clients and of projects that
have any after. -/
def limiterCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 20 do
    let l : Limiter.Limits := ⟨1 + (← below 9), 1 + (← below 5), 1 + (← below 3)⟩
    out := out ++ [s!"limiter {l.total} {l.perProject} {l.perClient}"]
    let mut o : Limiter.Open Nat Nat := ⟨[], []⟩
    let mut slots : List (Nat × Nat) := []
    for _ in List.range 20 do
      let c ← below 4
      -- Mostly the same one; an address may become another project's.
      let p ← if ← chance 80 then pure (c / 2) else below 3
      let kept := fun (o : Limiter.Open Nat Nat) => s!"{o.clients.length} {o.projects.length}"
      if (← chance 60) || !slots.contains (c, p) then
        match Limiter.acquire l o c p with
        | some o' =>
          o := o'; slots := (c, p) :: slots; out := out ++ [s!"acquire {c} {p} = true {kept o}"]
        | none => out := out ++ [s!"acquire {c} {p} = false {kept o}"]
      else
        o := Limiter.drop o c p
        slots := slots.erase (c, p)
        out := out ++ [s!"drop {c} {p} = {kept o}"]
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

def policyRules (targets : List String) : Gen (List Policy.Rule) := do
  let name := pick ("ghost" :: workloads)
  let group : Gen Policy.Group := do
    if ← chance 20 then return .all
    let ns ← times (1 + (← below 3)) name
    return .names ns.eraseDups
  upTo 7 do
    let src ← group
    match ← below 5 with
    | 0 => return ⟨src, .internet (← times (1 + (← below 3)) (pick targets)), false⟩
    | 1 => return ⟨src, .bucket (← pick ["uploads", "backups"]) (← pick [.read, .write, .readWrite]), false⟩
    | _ => return ⟨src, .group (← group) (← upTo 2 (return ⟨← pick ports, ← proto⟩)), ← chance 30⟩

def accessText : Policy.Access → String
  | .read => "read"
  | .write => "write"
  | .readWrite => "read-write"

def portText (p : Policy.Port) : String := s!"{p.port}/{protoText p.proto}"

def ruleText (r : Policy.Rule) : String :=
  let groupText : Policy.Group → String
    | .all => "*"
    | .names ns => "{" ++ ", ".intercalate ns ++ "}"
  let dst := match r.dst with
    | .group g ps => groupText g ++ if ps.isEmpty then "" else ":" ++ ", ".intercalate (ps.map portText)
    | .internet ts => "internet: " ++ ", ".intercalate ts
    | .bucket b a => s!"bucket:{b} ({accessText a})"
  s!"{groupText r.src} {if r.both then "<->" else "->"} {dst}"

def policyCase (i : Nat) : Gen String := do
  let rules ← policyRules targets
  let eps := workloads.take (1 + (← below 5))
  let expected := eps.flatMap fun a =>
    let e := Policy.effective rules eps a
    e.flows.map (fun f => s!"flow {a} {f.to} {(f.port.map portText).getD "any"}") ++
    e.egress.map (s!"egress {a} {·}") ++
    e.buckets.map fun g => s!"bucket {a} {g.bucket} {accessText g.access}"
  return "\n".intercalate ([s!"case {i}", s!"endpoints {" ".intercalate eps}"] ++
    rules.map (s!"rule {ruleText ·}") ++ expected) ++ "\n"

/-! ## Projects and their instances -/

/-- Internet targets, and what they say. -/
def egressRules : List (String × Daemon.EgressRule) := [
  ("api.stripe.com:443/tcp", ⟨.host "api.stripe.com".toList, .tcp, 443⟩),
  ("*.docker.io:443/tcp", ⟨.host "*.docker.io".toList, .tcp, 443⟩),
  ("1.0.0.0/8:443/tcp", ⟨.range4 (Cidr.ofNat 32 (ip4 1 0 0 0) 8), .tcp, 443⟩),
  ("10.1.0.0/16:5432/tcp", ⟨.range4 (Cidr.ofNat 32 (ip4 10 1 0 0) 16), .tcp, 5432⟩),
  ("100.0.0.0/8:53/udp", ⟨.range4 (Cidr.ofNat 32 (ip4 100 0 0 0) 8), .udp, 53⟩),
  ("*:53/udp", ⟨.any, .udp, 53⟩),
  ("[2606:4700::/32]:443/tcp", ⟨.range6 (Cidr.ofNat 128 (ip6 0x2606 0x4700 0 0 0 0 0 0) 32), .tcp, 443⟩),
  ("[2001::/16]:80/tcp", ⟨.range6 (Cidr.ofNat 128 (ip6 0x2001 0 0 0 0 0 0 0) 16), .tcp, 80⟩)]

def networkCase (i : Nat) : Gen String := do
  let mut lines := [s!"case {i}"]
  let mut projects : List (String × Daemon.Project) := []
  let mut restoring : List (String × String) := []
  for name in ["blog", "shop"] do
    let ws := workloads.take (1 + (← below 5))
    let buckets := ["uploads", "backups"].take (← below 3)
    for w in ws do
      let db ← pick ["-", "-", "database", "restoring"]
      if db == "restoring" then restoring := (name, w) :: restoring
      lines := lines ++ [s!"workload {name} {w} {db}"]
    lines := lines ++ buckets.map (s!"bucket {name} {·}")
    let rules ← policyRules (egressRules.map (·.1))
    lines := lines ++ rules.map (s!"rule {name} {ruleText ·}")
    projects := (name, ⟨rules, ws, buckets⟩) :: projects
  let mut live : List Daemon.Instance := []
  for k in List.range (← below 9) do
    -- Some whose project or workload is gone.
    let inst : Daemon.Instance := {
      project := ← pick ["blog", "shop", "shop", "shop", "gone"]
      workload := ← pick workloads
      orphaned := ← chance 20
      nets := ← (List.range (← pick [1, 1, 1, 2, 0])).mapM fun n => do
        let ip6 := ip6 0xfd12 0x3456 0x789a (1 + n) 0 0 0 (2 + k)
        return ⟨if n == 0 then "default" else "other", tapPrefix ++ (toString (10 * k + n)).toList,
          ip4 10 80 n (2 + k), if ← chance 90 then some ip6 else none⟩ }
    live := live ++ [inst]
    lines := lines ++ [s!"instance i{k} {inst.project} {inst.workload} {if inst.orphaned then "orphaned" else "-"}"] ++
      inst.nets.map fun a =>
        s!"net {a.network} {chars a.tap} {ip4Text a.ip} {(a.ip6.map ip6Text).getD "-"}"
  let W : Daemon.World := {
    live, projects := (projects.lookup ·)
    restoring := fun i => restoring.contains (i.project, i.workload)
    egress := fun t => (egressRules.lookup t).getD ⟨.any, .tcp, 0⟩ }
  return "\n".intercalate (lines ++ policyLines W.compute) ++ "\n"

/-! ## Grants -/

/-- Texts of each kind, some of them wrong. Those that are written most often are
there more than once. -/
def workloadTexts : List String :=
  ["shop/web", "shop/web", "shop/*", "*", "*/web", "sh*/we*", "blog/*", "shop/w", "shop/web*",
   "", "/", "shop", "shop/", "/web", "s*p/web", "shop/web/x", "**", "*/*", "shop/**", "hop*/*", "shop/eb*", "*/-2*"]
def portTexts : List String :=
  ["*", "tcp:*", "tcp:80", "tcp:80", "80", "80-90", "udp:53-60", "udp:*", "tcp:1-65535", "+80",
   "tcp:080", "", "0", "tcp:0-80", "90-80", "65535", "65536", "tcp:80-*", "80-90-100", "80-",
   "-80", "icmp:*", "TCP:80", "tcp:", "tcp:udp:80", "80/tcp", "**", "tcp:99999999999999999999",
   "+", "++80", "8 0".replace " " "_"]
def hostTexts : List String := ["beast", "beast", "be*", "*", "other", "", "b*t", "beast*"]
def deviceTexts : List String :=
  ["tag:nas", "tag:nas", "nas", "nas.tail1.ts.net", "*", "na*", "tag:", "tag:*", "laptop",
   "group:dev", "100.64.0.2", "fd7a::2", "1.2.3", "1.2.3.4.5", "1.2.3.256", "1.2.3.04", "1.2.3.*",
   "0.0.0.0", "", "n*s", "as*", "tail1*"]

def grantsCases : Gen String := do
  let quoted (s : String) := s!"\"{s}\""
  let result (o : Option Bool) := (o.map toString).getD "none"
  let ws : List (String × String) := [("shop", "web"), ("shop", "web-2"), ("blog", "web"), ("shop", "w")]
  let ps : List (Proto × Nat) := [(.tcp, 80), (.udp, 80), (.tcp, 1), (.udp, 53), (.tcp, 90), (.tcp, 91), (.udp, 65535)]
  let ds : List (String × List String) :=
    [("nas.tail1.ts.net", ["tag:nas", "tag:x"]), ("laptop.tail1.ts.net", []), ("1.2.3.04", ["tag:"]), ("na", ["tag:*"])]
  let chars2 (w : String × String) := (w.1.toList, w.2.toList)
  let device (d : String × List String) : Grants.Device := ⟨d.1.toList, d.2.map (·.toList)⟩
  let port (p : Proto × Nat) := s!"{protoText p.1}:{p.2}"
  let mut out : List String := []
  for t in workloadTexts.eraseDups do
    for w in ws do
      out := out ++ [s!"workloads {quoted t} {w.1}/{w.2} = {result ((Grants.Workloads.parse t.toList).map (·.has (chars2 w)))}"]
  for t in portTexts.eraseDups do
    for p in ps do
      out := out ++ [s!"ports {quoted t} {port p} = {result ((Grants.Ports.parse t.toList).map (·.has p.1 p.2))}"]
  for t in deviceTexts.eraseDups do
    for d in ds do
      out := out ++ [s!"devices {quoted t} {" ".intercalate (d.1 :: d.2)} = {result ((Grants.Devices.parse t.toList).map (·.has (device d)))}"]
  -- Whole entries, mostly of texts that are right.
  let texts (l : List String) : Gen (List String) := do
    upTo 3 do if ← chance 85 then pick (l.take 6) else pick l
  let json (l : List String) := "[" ++ ",".intercalate (l.map quoted) ++ "]"
  let hosts : Gen (Option (List String)) := do
    if ← chance 60 then return none else return some (← texts hostTexts)
  let hostsJson (h : Option (List String)) := (h.map fun h => s!"\"hosts\":{json h},").getD ""
  let lists (l : List String) := l.map (·.toList)
  for _ in List.range 150 do
    let es ← upTo 3 (return (← hosts, ← texts workloadTexts, ← texts portTexts))
    let w ← pick ws
    let p ← if ← chance 80 then some <$> pick ps else pure none
    let got := Grants.mayEnter (es.map fun (h, d, i) => ⟨h.map lists, lists d, lists i⟩) "beast".toList (chars2 w) p
    let text := ",".intercalate (es.map fun (h, d, i) => "{" ++ hostsJson h ++ s!"\"dst\":{json d},\"ip\":{json i}}")
    out := out ++ [s!"enter {w.1}/{w.2} {opt port p} [{text}] = {got}"]
  for _ in List.range 150 do
    let es ← upTo 3 (return (← hosts, ← texts workloadTexts, ← texts deviceTexts, ← texts portTexts))
    let w ← pick ws
    let d ← pick (ds.take 2)
    let p ← if ← chance 80 then some <$> pick ps else pure none
    let got := Grants.mayReach (es.map fun (h, s, d, i) => ⟨h.map lists, lists s, lists d, lists i⟩)
      "beast".toList (chars2 w) (device d) p
    let text := ",".intercalate (es.map fun (h, s, d, i) =>
      "{" ++ hostsJson h ++ s!"\"src\":{json s},\"dst\":{json d},\"ip\":{json i}}")
    out := out ++ [s!"reach {w.1}/{w.2} {opt port p} [{text}] {" ".intercalate (d.1 :: d.2)} = {got}"]
  return "\n".intercalate out ++ "\n"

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

/-! ## Packets -/

def hexBytes (b : Dns.Bytes) : String :=
  if b.isEmpty then "-" else
  String.join <| b.map fun x => String.ofList ((Nat.toDigits 16 (256 + x.toNat)).drop 1)

/-- Damage: other bytes here and there, an end cut off, or something after it. -/
def damage (b : Dns.Bytes) : Gen Dns.Bytes := do
  let mut b := b
  for _ in List.range (← below 3) do
    b := b.set (← below (b.length + 1))
      (UInt8.ofNat (← pick [0, 1, 2, 4, 12, 28, 46, 63, 64, 128, 191, 192, 255, ← below 256]))
  if ← chance 25 then b := b.take (← below (b.length + 1))
  if ← chance 10 then b := b ++ (← upTo 6 (return UInt8.ofNat (← below 256)))
  return b

def dnsName : Gen Dns.Bytes := do
  let ls ← upTo 4 <| pick ["api", "API", "stripe", "com", "x", "a.b", "docker", "ownlab", "internal",
    "é", String.ofList (List.replicate 63 'q'), String.ofList (List.replicate 64 'q')]
  return ls.flatMap (fun l => UInt8.ofNat l.utf8ByteSize :: l.toUTF8.toList) ++ [0]

def dnsQuery : Gen Dns.Bytes := do
  let flags ← pick [0, 0x0100, 0x0100, 0x7920, 0x8000]
  return Dns.be16 (← below 65536) ++ Dns.be16 flags ++ Dns.be16 (← pick [1, 1, 1, 1, 1, 0, 2]) ++
    Dns.be16 0 ++ Dns.be16 0 ++ Dns.be16 0 ++ (← dnsName) ++ Dns.be16 (← pick [1, 1, 28, 28, 5]) ++
    Dns.be16 (← pick [1, 1, 1, 3])

/-- What an upstream server might say: names written out or not, and records of any
type, with lengths that may be wrong. -/
def dnsReply : Gen Dns.Bytes := do
  let records ← upTo 4 do
    -- The last isn't a pointer: lengths of 64 and over are reserved.
    let name ← if ← chance 60 then pure [0xC0, 0x0C] else if ← chance 80 then dnsName else pure [0x80, 0x0C]
    let (rtype, len) ← pick [(1, 4), (28, 16), (5, 7), (1, 16), (28, 4), (1, 4), (28, 16)]
    let data ← times len (return UInt8.ofNat (← below 256))
    let says ← if ← chance 90 then pure len else below 20
    return name ++ Dns.be16 rtype ++ Dns.be16 1 ++ Dns.be32 (← below (2 ^ 32)) ++ Dns.be16 says ++ data
  let qs ← upTo 2 (return (← dnsName) ++ Dns.be16 1 ++ Dns.be16 1)
  let count ← if ← chance 90 then pure records.length else below 7
  return Dns.be16 (← below 65536) ++ Dns.be16 0x8180 ++ Dns.be16 qs.length ++ Dns.be16 count ++
    Dns.be32 0 ++ qs.flatten ++ records.flatten

def dnsCases : Gen String := do
  let mut out : List String := []
  let addr (f : Family) (a : Nat) := if f == .v4 then ip4Text a else ip6Text a
  let some' : Gen (Family × Nat) := do
    if ← chance 50 then return (.v4, ← below (2 ^ 32)) else return (.v6, ← pick src6s)
  for _ in List.range 150 do
    let b ← dnsQuery
    let b ← if ← chance 50 then damage b else pure b
    out := out ++ [s!"query {hexBytes b} = " ++ match Dns.parseQuery b with
      | none => "none"
      | some q => s!"{q.id} {q.flags} {q.qtype} {q.qclass} {hexBytes (Dns.nameText q.labels)} {hexBytes q.question}"]
    let some q := Dns.parseQuery b | continue
    let rcode ← pick [0, 2, 3, 5]
    let aa ← chance 50
    let ttl ← pick [0, 5, 60, 2 ^ 32 - 1]
    let addrs ← upTo 3 some'
    let r := Dns.buildResponse q rcode aa addrs ttl
    out := out ++ [s!"response {hexBytes b} {rcode} {aa} {ttl} {list (fun a => addr a.1 a.2) addrs} = {hexBytes r}"]
    let mut r ← if ← chance 60 then damage r else pure r
    if ← chance 30 then
      -- Upper case where there was lower case.
      r := r.take 12 ++ (r.drop 12).map fun b => if 97 ≤ b ∧ b ≤ 122 then b - 32 else b
    out := out ++ [s!"matches {hexBytes b} {hexBytes r} = {Dns.isResponseTo q r}"]
  for _ in List.range 200 do
    let b ← dnsReply
    let b ← if ← chance 40 then damage b else pure b
    out := out ++ [s!"answers {hexBytes b} = " ++
      list (fun r : Learned.Record => s!"{addr r.family r.dst},{r.ttl}") (Dns.answerAddresses b)]
  return "\n".intercalate out ++ "\n"

def flowCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 100 do
    let byte : Gen UInt8 := return UInt8.ofNat (← below 256)
    let p := Dns.packet (← byte) (← byte) (← byte) (← below 65536) (← pick [6, 6, 6, 17, 17, 0, 1, 58])
      (← below 256) (← pick src6s) (← pick src6s) (← below 65536) (← pick ports) (← upTo 5 byte)
    let p ← if ← chance 40 then damage p else pure p
    out := out ++ [s!"{hexBytes p} = " ++ match Dns.flowOf p with
      | none => "none"
      | some f => s!"{ip6Text f.src} {ip6Text f.dst} {protoText f.proto}:{f.port}"]
  return "\n".intercalate out ++ "\n"

/-! ## Policies as text -/

/-- `Ipv4Addr::from_str`. -/
def read4 (s : List Char) : Option Nat :=
  if Grants.isIpv4 s then
    some <| (s.splitOn '.').foldl (fun a p => 256 * a + (Grants.parseU16 p).getD 0) 0
  else none

/-- `Ipv6Addr::from_str`. -/
def read6 (s : List Char) : Option Nat := do
  let group (g : List Char) : Option Nat := do
    if g.isEmpty || g.length > 4 then none else
    g.foldlM (fun n c =>
      let c := PolicyText.lowerChar c
      if isDigit c then some (16 * n + (c.toNat - 48))
      else if 'a' ≤ c && c ≤ 'f' then some (16 * n + (c.toNat - 87)) else none) 0
  -- The last two groups may be an IPv4 address.
  let groups (s : List Char) : Option (List Nat) :=
    if s.isEmpty then some [] else
    let gs := s.splitOn ':'
    match read4 (gs.getLastD []) with
    | some a => (gs.dropLast.mapM group).map (· ++ [a / 65536, a % 65536])
    | none => gs.mapM group
  let all ← match PolicyText.splitStr "::".toList s with
    | some (a, b) => do
      if '.' ∈ a then none else
      let a ← groups a
      let b ← groups b
      if 7 < a.length + b.length then none
      else some (a ++ List.replicate (8 - a.length - b.length) 0 ++ b)
    | none => groups s
  if all.length = 8 then some (all.foldl (fun a g => 65536 * a + g) 0) else none

/-- `Ipv6Addr`'s `Display`: the first of the longest runs of two or more zeros is
left out. -/
def write6 (a : Nat) : String :=
  let gs := (List.range 8).map fun i => a >>> (16 * (7 - i)) % 65536
  if a >>> 32 = 0xffff then "::ffff:" ++ ip4Text (a % 2 ^ 32) else
  let run (i : Nat) := ((gs.drop i).takeWhile (· = 0)).length
  let best := (List.range 8).foldl (fun b i => if run b < run i then i else b) 0
  let text (l : List Nat) := ":".intercalate (l.map hex)
  if run best < 2 then text gs
  else text (gs.take best) ++ "::" ++ text (gs.drop (best + run best))

def nets : PolicyText.NetText where
  parse s :=
    let length (s : List Char) (digits most : Nat) : Option Nat :=
      if s.length ≤ digits && s.head? != some '+' then (Grants.parseU16 s).filter (· ≤ most) else none
    match PolicyText.splitStr ['/'] s with
    | some (a, l) =>
      match read4 a, read6 a with
      | some a, _ => (length l 2 32).map (⟨.v4, a, ·⟩)
      | _, some a => (length l 3 128).map (⟨.v6, a, ·⟩)
      | _, _ => none
    | none =>
      match read4 s, read6 s with
      | some a, _ => some ⟨.v4, a, 32⟩
      | _, some a => some ⟨.v6, a, 128⟩
      | _, _ => none
  print n := s!"{if n.family == .v4 then ip4Text n.addr else write6 n.addr}/{n.length}".toList

def egressTexts : List String := ["api.stripe.com:443", "*.Docker.io:443/tcp", "*:53/udp", "*:443",
  "10.1.2.3/8:5432", "1.2.3.4:80/udp", "1.2.3.4/032:80", "1.2.3.4/32:080", "1.2.3.4/33:80", "1.2.3:80",
  "1.2.3.04:80", "[2001:DB8::/32]:443", "2606:4700:0:0:1::1:443/udp", "[::ffff:10.0.0.1]:80", "[::]:80",
  "[::/0]:80", "[1:2:3:4:5:6:7:8/128]:1", "[1:0:0:4:0:0:0:8]:1", "[::1.2.3.4/129]:1", "1::2::3:4",
  "[api.com]:443", "[*]:53", "[[::1]]:1", "x:0", "x:65535", "x:65536", "x:+7", "x", ":80", "a_b:80", "-a.b:80", "a-.b:80",
  "a..b:80", "*.:80", "*.*.b:80", "*a.b:80", "x:80/TCP", "x:80/", "x:/tcp", "x:80/tcp/udp", "é.com:80",
  String.ofList (List.replicate 63 'a') ++ ".b:80", String.ofList (List.replicate 64 'a') ++ ".b:80",
  ".".intercalate (List.replicate 127 "a") ++ ":80", ".".intercalate (List.replicate 128 "a") ++ ":80"]

/-- Lines of a policy, many of them wrong. -/
def lineTexts : List String := ["api->db:5432", " api  ->  db : 5432 ", "api -> db:", "api -> db:80,",
  "api -> db", "a -> b -> c", "a <-> b:1/udp,2", "a <-> internet: *:1", "a <-> bucket:b", "a - > b",
  "a --> b", "a <--> b", "a <- b", "a -> <-> b", "tailnet -> a", "a -> tailnet", "a -> tailnet:80", "a -> tailnets",
  "internet -> a", "a -> internet", "a -> internet:", "a -> internet :*:1,", "a -> internet: ,", "a -> internets:80",
  "a -> internet-x:80", "internets -> a", "{internet} -> a", "{a, tailnet} -> a", "a -> {bucket}:1",
  "bucket -> a", "bucket:x -> a", "bucketx -> a", "a -> bucket", "a -> bucket :b", "a -> bucket: b",
  "a -> bucket:b(read)", "a -> bucket:b ( write )", "a -> bucket:b (read-write) ", "a -> bucket:b (all)",
  "a -> bucket:b (read", "a -> bucket:b read)", "a -> bucket:b (read) x", "a -> bucket:internet", "a -> bucket:",
  "* -> *", "{*} -> a", "*, a -> b", "{} -> a", "{,} -> a", "{a} -> b", "{a,,b,a} -> {b, c ,b}:1, 2/udp",
  "{a, b -> c", "a, b -> c", "a -> {b, c", "a -> {b:1, c}", "a -> {b}x:1", "a -> {b} :1", "a -> {b}:1:2", "a -> b:1:2",
  "a -> {b}}:1", "{{a} -> b", "A -> b", "a-b -> c-", "1a -> b", "-> a", "a ->", "->", "", "# a -> b", "a -> b # -> c",
  "a -> b#c", "a\t->\u3000b", "a -> b\r", "a -> b:1/ udp", "a -> b: 1", "a\u200b -> b", "a -> b:0", "a -> é"]

def policyTextCases : Gen String := do
  let mut out : List String := []
  for t in egressTexts do
    out := out ++ [s!"egress {t} = " ++ match PolicyText.parseEgress nets t.toList with
      | none => "none"
      | some e => chars (PolicyText.printEgress nets e)]
  let ruleLine (t : List Char) : String :=
    match PolicyText.parsePolicy nets t with
    | [r] => chars (PolicyText.printRule r)
    | _ => "none"
  let escape (t : List Char) := "".intercalate (t.map fun c =>
    if c == '\t' then "\\t" else if c == '\r' then "\\r" else c.toString)
  for t in lineTexts do
    out := out ++ [s!"line {escape t.toList} = {ruleLine t.toList}"]
  for _ in List.range 300 do
    let [r] ← times 1 (return (← policyRules (egressTexts.take 19))) | continue
    for r in r.take 1 do
      let mut t := (ruleText r).toList
      for _ in List.range (← pick [0, 1, 1, 2]) do
        let i ← below (t.length + 1)
        let c ← pick "a0-*{}():,<>/ .#[]\tA".toList
        t := match ← below 3 with
          | 0 => t.take i ++ c :: t.drop i
          | 1 => t.take i ++ t.drop (i + 1)
          | _ => t.take i ++ c :: t.drop (i + 1)
      out := out ++ [s!"line {escape t} = {ruleLine t}"]
  return "\n".intercalate out ++ "\n"

/-! ## S3 requests -/

def signedHeaders : List String := ["host", "x-amz-content-sha256", "x-amz-date", "x-amz-meta-k",
  "x-amz-copy-source", "range", "accept"]

def canonicalCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 200 do
    let query ← upTo 4 (return (← pick ["prefix", "uploads", "a", "a", "b c", "", "Ä", "~x"],
      ← pick ["", "1", "2", "a/b", "&=%", "+ ", "é\n", "Az09-_.~"]))
    -- Written with more or less encoded, and no `=` where it isn't needed.
    let raw (s : String) : Gen String := do
      let bs ← s.toUTF8.toList.mapM fun b => do
        if Sigv4.unreserved b && (← chance 80) then return chars [Char.ofNat b.toNat]
        else return "%" ++ (if ← chance 50 then hexBytes [b] else (hexBytes [b]).toUpper)
      return String.join bs
    let queryText ← query.mapM fun (k, v) => do
      let k' ← raw k
      if v == "" && k != "" && (← chance 50) then return k' else return k' ++ "=" ++ (← raw v)
    let headers ← times 6 (return (← pick signedHeaders,
      ← pick ["a", "b,c", " a  b ", "a\tb", "", "x y z", "*", "é"]))
    let headers ← if ← chance 60 then pure (headers.filter (·.2 != "é")) else pure headers
    let once := headers.foldl (fun hs h => if hs.any (·.1 == h.1) then hs else hs ++ [h]) []
    let headers ← if ← chance 60 then pure once else pure headers
    let signed := signedHeaders.take (1 + (← below 7))
    let r : Sigv4.Request := {
      method := (← pick ["GET", "PUT"]).toList
      path := (← pick ["/", "/b/k%20x", "/b//k", "/%C3%A9"]).toList
      query := query.map fun (k, v) => (k.toUTF8.toList, v.toUTF8.toList)
      header := fun n => (headers.filter (·.1.toList == n)).map fun (_, v) =>
        if v == "é" then none else some v.toList }
    let escape (s : String) := (s.replace "\t" "\\t").replace "\n" "\\n"
    out := out ++ [s!"request {chars r.method} {chars r.path} {"&".intercalate queryText}",
      s!"signed {";".intercalate signed}"] ++
      headers.map (fun (n, v) => s!"header {n}:{escape v}") ++
      [s!"canonical {((Sigv4.canonical (signed.map (·.toList)) r).map (escape ∘ chars)).getD "none"}",
       s!"enough {Sigv4.signsEnough (signed.map (·.toList)) (headers.map (·.1.toList))}"]
  return "\n".intercalate out ++ "\n"

/-- Not a signature, but as good as one here: other statements have others. The
Rust test puts the real ones in their place. -/
def standIn (s : Chunked.Statement) : Sigv4.Bytes :=
  let bytes := match s with
    | .chunk prev data => 1 :: prev ++ data
    | .trailer prev text => 2 :: prev ++ (chars text).toUTF8.toList
  let n := bytes.foldl (fun n b => (n * 1000003 + b.toNat + 1) % (2 ^ 256 - 189)) 7
  ((Nat.toDigits 16 (2 ^ 256 + n)).drop 1).map fun c => UInt8.ofNat c.toNat

def chunkedCases : Gen String := do
  let mut out : List String := []
  let bytes (s : String) := s.toUTF8.toList
  for k in List.range 250 do
    let signed ← chance 60
    let mac : Option Chunked.Mac := if signed then some standIn else none
    let seed := Chunked.ascii (String.ofList (List.replicate 64 'e'))
    let cs ← upTo 3 do
      times (1 + (← below 20)) (return UInt8.ofNat (← pick [13, 10, 48, 59, 97, 255, ← below 256]))
    let ss := Chunked.statements mac seed cs
    let last := match ss.getLast? with
      | some s => standIn s
      | none => seed
    -- Trailing headers, in the order they are signed in or not.
    let trailers ← upTo 2 (pick ["x-amz-checksum-crc32c:sOO8/Q==", "X-Amz-B : 1", "a:b:c", "a:"])
    let canonical := (trailers.map fun t =>
      match t with
      | "X-Amz-B : 1" => "x-amz-b:1\n"
      | t => t ++ "\n").mergeSort (fun a b => decide (a.toList ≤ b.toList))
    let ts := Chunked.Statement.trailer last (String.join canonical).toList
    let withTrailers := !trailers.isEmpty && (← chance 60)
    let block ← if !withTrailers then pure [] else do
      let sig := if ← chance 90 then bytes "x-amz-trailer-signature:" ++ standIn ts ++ [13, 10] else []
      pure ((trailers.flatMap fun t => bytes t ++ [13, 10]) ++ if signed then sig else [])
    let sent := (Chunked.write mac seed cs).dropLast.dropLast ++ block ++ [13, 10]
    -- Then someone changes it.
    let mut b := sent
    match ← pick [0, 0, 1, 1, 2, 3, 4, 5] with
    | 0 => pure ()
    | 1 => b := b.set (← below b.length) (UInt8.ofNat (← pick [13, 10, 48, 49, 50, 65, 59, 43, 255]))
    | 2 => b := b.take (← below (b.length + 1))
    | 3 =>
      -- Chunks left out, repeated, or in another order.
      let whole := fun (p : Sigv4.Bytes × Sigv4.Bytes) =>
        Chunked.writeChunk (mac.map fun _ => p.2) p.1 ++ [13, 10]
      let mut parts := (ss.map fun s => (s.data, standIn s)).map whole
      -- Or one without a signature.
      if ← chance 40 then parts := parts.set (← below parts.length) (Chunked.writeChunk none [1] ++ [13, 10])
      b := (← times (parts.length) (pick parts)).flatten ++ whole ([], last)
    | 4 => b := b.take (← below b.length) ++ b.drop (← below b.length)
    | _ =>
      let i ← below b.length
      b := b.take i ++ [UInt8.ofNat (← pick [48, 43, 97, 59, 10])] ++ b.drop i
    out := out ++ [s!"case {k} {signed}"]
    if signed then
      out := out ++ (ss ++ if withTrailers then [ts] else []).map fun s => match s with
        | .chunk prev data => s!"sign chunk {hexBytes (standIn s)} {hexBytes prev} {hexBytes data}"
        | .trailer prev text => s!"sign trailer {hexBytes (standIn s)} {hexBytes prev} {hexBytes (bytes (chars text))}"
    out := out ++ [s!"body {hexBytes b}", "decoded " ++ match Chunked.decode mac seed b with
      | none => "none"
      | some ss => hexBytes (Chunked.body ss)]
  -- Lines around the limits.
  for line in ["10", "0010", "+10", "+", "", "g", "0000000000000010", "00000000000000010", "10;", "10;x",
      "10;chunk-signature=" ++ String.ofList (List.replicate 64 'A'),
      "10;chunk-signature=" ++ String.ofList (List.replicate 63 'A'),
      "10;chunk-signature=" ++ String.ofList (List.replicate 64 'g'), "10 ", "1a", "1A", "1`", "1@", "1G", "1/", "1:"] do
    for ending in [[13], [], [13, 13]] do
      out := out ++ [s!"line {hexBytes (bytes line ++ ending)} " ++
        match Chunked.parseMeta (bytes line ++ ending) with
        | none => "none"
        | some m => s!"{m.size} {(m.signature.map hexBytes).getD "-"}"]
  return "\n".intercalate out ++ "\n"

/-- One of these, made only if it is picked. -/
def pick' [Inhabited α] (l : List (Gen α)) : Gen α := do (l.getD (← below l.length) (return default))

def sometimes (n : Nat) (g : Gen α) : Gen (Option α) := do
  if ← chance n then return some (← g) else return none

def bucketText (b : Buckets.Bucket) : String := s!"{chars b.project}/{chars b.name}"

deriving instance Inhabited for Buckets.Method

def bucketCases : Gen String := do
  let all : List Buckets.Bucket := [⟨"default".toList, "uploads".toList⟩, ⟨"shop".toList, "logs".toList⟩,
    ⟨"shop".toList, "uploads".toList⟩]
  let mut out : List String := []
  for _ in List.range 1000 do
    let project ← pick ["shop", "shop", "shop", "shop", "default", "other"]
    let grants ← times (← pick [0, 1, 2, 3, 3, 4]) (return (⟨(← pick ["uploads", "uploads", "logs", "logs", "nothing", "shop.uploads"]).toList,
      ← chance 70, ← chance 60⟩ : Buckets.Grant))
    let grants := grants.filter fun g => g.read || g.write
    let admin ← chance 25
    let p : Buckets.Principal := if admin then .admin else .workload project.toList grants
    let grantText (g : Buckets.Grant) :=
      s!"{chars g.bucket}:{if g.read then "r" else ""}{if g.write then "w" else ""}"
    let names := if admin then ["uploads", "nothing", "shop.uploads", "shop.logs", "default.uploads", "other.logs"]
      else ["uploads", "uploads", "uploads", "logs", "logs", "logs", "nothing", "shop.uploads"]
    let name ← pick names
    let key ← pick ["", "/", "/k", "/k", "/k", "/k", "/k", "/k", "/d/k", "//k"]
    let virtual ← chance 30
    let port ← pick ["", ":9000"]
    let noName ← chance 5
    let (uploadId, partNumber) ← pick [(false, false), (false, false), (false, false), (true, true),
      (true, false), (false, true)]
    let sub ← sometimes 15 (pick ["tagging", "acl", "retention", "legal-hold"])
    let r : Buckets.Request := {
      method := ← pick [.get, .get, .head, .put, .put, .put, .delete, .post, .post, .other]
      host := ((if virtual then name else "") ++
        (← pick (if virtual then [".s3.ownlab.internal"]
          else ["s3.ownlab.internal", "10.0.0.1", ".s3.ownlab.internal"])) ++ port).toList
      path := (if virtual then "/" ++ (key.drop 1).toString
        else if noName then "/" else "/" ++ name ++ key).toList
      delete := ← chance 50
      uploads := ← chance 10
      uploadId, partNumber, sub := sub.isSome
      copySource := ← sometimes 60 do
        let source := (← pick ["", "/"]) ++ (← pick names) ++
          (← pick ["/k", "/k", "/k", "/k?versionId=1/2", "//k", "", "/"])
        return source.toList }
    let method := match r.method with
      | .get => "GET" | .head => "HEAD" | .put => "PUT" | .delete => "DELETE" | .post => "POST"
      | .other => "PATCH"
    let query := [(r.delete, "delete"), (r.uploads, "uploads"), (r.uploadId, "uploadId=x"),
      (r.partNumber, "partNumber=1"), (r.sub, sub.getD "")].filterMap fun (b, q) => if b then some q else none
    let key := (Buckets.target r.host r.path).2.map chars |>.getD "-"
    let source : Option (PolicyText.Text × PolicyText.Text) := r.copySource.bind Buckets.copySource
    let sourceKey := (source.map fun s => chars s.2).getD "-"
    let answer := match Buckets.answer p all r with
      | .buckets names => s!"buckets {list id (names.map chars)}"
      | .refused .denied => "refused 403"
      | .refused .noBucket => "refused 404"
      | .refused .bad => "refused 400"
      | .refused .unsupported => "refused 501"
      | .does op b =>
        let op := match op with
          | .look => "look" | .get => "get" | .put => "put" | .delete => "delete"
          | .deleteMany => "delete-many" | .upload => "upload"
          | .copy src => s!"copy {bucketText src} {sourceKey}"
          | .copyPart src => s!"copy-part {bucketText src} {sourceKey}"
        s!"does {bucketText b} {key} {op}"
    out := out ++ [
      s!"as {if admin then "admin" else list id (project :: grants.map grantText)}",
      s!"{method} {chars r.host} {chars r.path}?{"&".intercalate query} {(r.copySource.map chars).getD "none"}",
      answer]
  return "\n".intercalate out ++ "\n"

def listingCases : Gen String := do
  let mut out : List String := []
  let text (s : PolicyText.Text) := hexBytes (chars s).toUTF8.toList
  let maybe (s : Option PolicyText.Text) := (s.map text).getD "none"
  let key (n : Nat) := upTo n (pick ['a', 'b', '/', '/', '-', 'é', '𝄞'])
  for _ in List.range 400 do
    let keys ← times (← below 12) (key 5)
    let index := ((keys.filter (· ≠ [])).mergeSort fun a b => decide (a ≤ b)).eraseDups
    let near : Gen PolicyText.Text := do
      let k ← pick ([] :: index)
      return k.take (← below (k.length + 1)) ++ (← if ← chance 30 then key 2 else pure [])
    let pre ← if ← chance 40 then near else pure []
    let delimiter ← sometimes 70 (pick ["/".toList, "/".toList, "a/".toList, "//".toList, "é".toList])
    let after ← sometimes 60 near
    let max ← pick [0, 1, 2, 3, 100]
    let p := Listing.page index pre delimiter after max
    out := out ++ [s!"{list id (index.map text)}|{text pre}|{maybe delimiter}|{maybe after}|{max}|" ++
      s!"{list id ((p.entries.filter (!·.2)).map (text ·.1))}|{list id ((p.entries.filter (·.2)).map (text ·.1))}|" ++
      s!"{p.truncated}|{maybe p.next}"]
  return "\n".intercalate out ++ "\n"

def rangeCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 300 do
    let number := pick ["", "", "0", "1", "3", "9", "10", "11", "+2", "x", "18446744073709551615", "18446744073709551616"]
    let value := (← pick ["bytes=", "bytes=", "bytes=", "bytes=", "bytes=", "Bytes=", ""]) ++ (← number) ++
      (← pick ["-", "-", "-", "-", "", "--", ",1-"]) ++ (← number)
    let size ← pick [0, 1, 4, 10, 1000]
    out := out ++ [s!"{size} {(Listing.parseRange value.toList size).elim "none" fun (a, b) => s!"{a}-{b}"} {value}"]
  return "\n".intercalate out ++ "\n"

deriving instance Inhabited for Published.Ip
deriving instance Inhabited for Storage.Condition
deriving instance Inhabited for Web.Level
deriving instance Inhabited for Uplink.Ip
deriving instance Inhabited for Names.Net
deriving instance Inhabited for Names.Instance
deriving instance Inhabited for Web.Scope
deriving instance Inhabited for SignIn.Token
instance : Inhabited Storage.Upload := ⟨⟨"", fun _ => none⟩⟩

/-! ## Published ports -/

def ipText : Published.Ip → String
  | .v4 a => ip4Text a
  | .v6 a => ip6Text a

def socketText : Published.Ip × Nat → String
  | (.v4 a, port) => s!"{ip4Text a}:{port}"
  | (.v6 a, port) => s!"[{ip6Text a}]:{port}"

def publishedCase (k : Nat) : Gen String := do
  let ip : Gen Published.Ip := pick [.v4 (ip4 127 0 0 1), .v4 (ip4 127 0 0 1), .v4 0, .v4 (ip4 192 168 1 2), .v6 0, .v6 1]
  let port := pick [80, 5000, 8080, 8080, 8081, 8090]
  let H : Published.Host := {
    bind := ← ip
    first := ← pick [0, 80, 1024]
    registry := ← sometimes 70 (return (← ip, 5000))
    setup := ← sometimes 70 (return (← ip, 8090)) }
  let mut lines := [s!"case {k}",
    s!"host {ipText H.bind} {H.first} {(H.registry.map socketText).getD "none"} {(H.setup.map socketText).getD "none"}"]
  let mut all : Published.Projects := []
  for project in ["blog", "shop", "wiki"] do
    let mut ws : List Published.Workload := []
    for name in ["api", "db", "web"].take (← below 4) do
      let ports ← upTo 2 (return (⟨← port, ← pick [80, 443], ← sometimes 60 ip, ← chance 93⟩ : Published.Port))
      let idle ← chance 25
      ws := ws ++ [⟨name, ports, idle⟩]
      lines := lines ++ [s!"workload {project} {name}" ++ String.join (ports.map fun p =>
        s!" {(p.bind.map ipText).getD "-"},{p.host},{p.guest},{if p.tcp then "tcp" else "udp"}")]
      if idle then lines := lines ++ [s!"idle {project} {name}"]
    all := all ++ [(project, ws)]
  let project ← pick ["blog", "shop", "wiki"]
  lines := lines ++ [s!"check {project}"] ++
    (Published.problems H all project ((all.lookup project).getD [])).map fun e =>
      let why := match e.why with
        | .privileged => "privileged" | .registry => "registry" | .setup => "setup" | .udp => "udp"
        | .taken o w => s!"taken {o}/{w}"
        | .twice w => s!"twice {w}"
      s!"problem workload[{e.workload}].ports[{e.index}] {why}"
  let restoring := ["db"].filter fun _ => k % 3 == 0
  let mut live : List Published.Instance := []
  for n in List.range (← below 9) do
    let workload ← pick ["api", "web", "web", "db", "gone"]
    let i : Published.Instance := {
      project := ← pick ["blog", "shop", "wiki", "gone"], workload
      ip := ← sometimes 92 (pure (ip4 10 80 0 (2 + n)))
      running := ← chance 85, orphaned := ← chance 10, restoring := restoring.contains workload }
    live := live ++ [i]
    lines := lines ++ [s!"instance i{n} {i.project} {i.workload} {(i.ip.map ip4Text).getD "-"}" ++
      (if i.running then " running" else "") ++ (if i.orphaned then " orphaned" else "") ++
      (if i.restoring then " restoring" else "")]
  let keys := (all.flatMap fun (_, ws) => (Published.entries ws).map fun (_, _, p) => (H.on p, p.host)).eraseDups
  for key in keys do
    let to := live.flatMap (Published.sockets H all key)
    if !to.isEmpty || Published.kept H all key then
      lines := lines ++ [" ".intercalate (s!"publish {ipText key.1} {key.2}" ::
        to.map fun (a, p) => s!"{ip4Text a}:{p}")]
  return "\n".intercalate lines ++ "\n"

def publishedCases : Gen String := return String.join (← (List.range 150).mapM publishedCase)

/-- Lines of what other programs listen on, what is published, and what is bound then and what
isn't. A socket is an address, of `0.0.0.0`, `127.0.0.1`, and `127.0.0.2`, and one of two ports. -/
def listenerCases : Gen String := do
  let mut out : List String := []
  let all : List Listeners.Socket := [0, 1].flatMap fun p => [0, 1, 2].map fun a => (.v4 a, p)
  let text (l : List Listeners.Socket) := commas <| (all.filter (· ∈ l)).map fun
    | (.v4 a, p) => s!"{a}:{p}"
    | (.v6 _, _) => "?"
  for k in List.range 30 do
    out := out ++ [s!"case {k}"]
    let mut bound : List Listeners.Socket := []
    for _ in List.range 12 do
      let mut taken : List Listeners.Socket := []
      for s in ← upTo 2 (pick' (all.map pure)) do
        if !(taken ++ bound).any (Listeners.clash s) then taken := s :: taken
      let some : List Listeners.Socket ← all.filterM fun _ => chance 40
      let (now, failed) := Listeners.sync taken some bound
      bound := now
      out := out ++ [s!"{text taken} {text some} = {text now} {text failed}"]
  return "\n".intercalate out ++ "\n"

/-- Lines of instances, the size their workload is to have, and the sizes they have then, if
they aren't to be replaced. An instance is the size of its VM, whether it runs, how far it can
grow, and whether its VMM does what it is asked to. -/
def resizeCases : Gen String := do
  let mut out : List String := []
  let size : Gen Resize.Size := return (← pick [1, 2, 4], ← pick [256, 512, 1024])
  let text (s : Resize.Size) := s!"{s.1}x{s.2}"
  for _ in List.range 120 do
    let n ← below 4
    let insts : List Resize.Inst ← (List.range n).mapM fun id => return {
      id, gen := 1, size := ← size, wanted := (1, 256), running := ← chance 90
      room := ← pick' [return some (4, 1024), return some (4, 1024), return some (4, 1024),
        return some (← size), pure none] }
    let refuses ← (List.range n).filterM fun _ => chance 8
    let s ← size
    let inst (i : Resize.Inst) := ":".intercalate [text i.size, toString i.running,
      opt text i.room, toString (!refuses.contains i.id)]
    let after := match Resize.outcome insts refuses s with
      | some sizes => commas (sizes.map text)
      | none => "replaced"
    out := out ++ [s!"{commas (insts.map inst)} {text s} = {after}"]
  return "\n".intercalate out ++ "\n"

/-! ## Objects -/

/-- ETags are what they are of, and the test puts the digests in their place. -/
def storageCases : Gen String := do
  let mut out : List String := []
  let keys := ["a", "a/b", "ä"]
  let words := ["", "one", "two", "three"]
  let bytes (s : String) := s.toUTF8.toList
  let text (b : Storage.Bytes) := String.fromUTF8! ⟨b.toArray⟩
  let md5 (b : Storage.Bytes) := "md5:" ++ text b
  for k in List.range 60 do
    out := out ++ [s!"case {k}"]
    let mut d := Storage.Disk.empty
    let mut uploads : List (Nat × Storage.Upload) := []
    for n in List.range 25 do
      let key ← pick keys
      let etag := pick ["one", "two", "three"]
      let condition : Storage.Condition ← pick' [pure .none, pure .none, pure .absent,
        return .matches (match d.metas key with
          | some m => m.etag
          | none => "md5:x"),
        return .matches ("md5:" ++ (← etag))]
      let conditionText := match condition with
        | .none => "none"
        | .absent => "absent"
        | .matches e => s!"matches={e}"
      -- How far a write gets before the daemon stops: always all the way in the test.
      let write (d : Storage.Disk) (m : Storage.Meta) (b : Storage.Bytes) :=
        match Storage.commit d key m b condition with
        | some ss => (Storage.run d ss, "ok")
        | none => (d, "unmet")
      let op ← pick ["put", "put", "put", "delete", "reopen", "upload", "part", "part", "part",
        "complete", "complete", "abort"]
      let mut line := ""
      if op == "put" then
        let b := bytes (← pick words)
        let (d', result) := write d ⟨md5 b, n⟩ b
        d := d'
        line := s!"put {key} {conditionText} {hexBytes b} {result}"
      else if op == "delete" then
        d := Storage.run d (Storage.delete d key)
        line := s!"delete {key}"
      else if op == "reopen" then line := "reopen"
      else if op == "upload" then
        uploads := (n, ⟨key, fun _ => none⟩) :: uploads
        line := s!"upload {n} {key}"
      else match uploads with
      | [] => line := "reopen"
      | _ =>
        let (id, u) ← pick' (uploads.map pure)
        if op == "part" then
          let b := bytes (← pick words)
          let i ← pick [1, 2, 3, 10]
          uploads := uploads.map fun (j, v) =>
            if j == id then (j, { v with parts := Storage.set v.parts i (some b) }) else (j, v)
          line := s!"part {id} {i} {hexBytes b}"
        else if op == "abort" then
          uploads := uploads.filter (·.1 != id)
          line := s!"abort {id}"
        else
          -- Mostly the parts that are there.
          let there := [1, 2, 3, 10].filter fun i => (u.parts i).isSome
          let extra ← pick [1, 2, 3, 10]
          let named := if ← chance 15 then there ++ [extra] else there
          let named : List (Nat × Option String) ← named.mapM fun i => do
            let right := (u.parts i).map md5
            let other ← etag
            return (i, ← pick [none, right, right, right, right, some ("md5:" ++ other)])
          let named ← if ← chance 50 then pure named.reverse else pure named
          let (d', result) := match Storage.complete md5 u named with
            | none => (d, "invalid")
            | some b =>
              let etags := ((Storage.order named).getD []).map fun (p : Nat × Option String) =>
                ((u.parts p.1).map text).getD ""
              let m : Storage.Meta := ⟨"parts:" ++ "+".intercalate etags, n⟩
              match Storage.commit d u.key m b condition with
              | some ss => (Storage.run d ss, "ok")
              | none => (d, "unmet")
          d := d'
          if result == "ok" then uploads := uploads.filter (·.1 != id)
          line := s!"complete {id} {conditionText} {result}" ++ String.join (named.map fun (p : Nat × Option String) =>
            s!" {p.1}={p.2.getD "none"}")
      out := out ++ [line, "objects" ++ String.join (keys.filterMap fun k => (d.get k).map fun (m, b) =>
        s!" {k} {m.etag} {hexBytes b}")]
  return "\n".intercalate out ++ "\n"

/-! ## The console -/

def some' (f : α → String) : Option α → String := fun o => (o.map f).getD "none"

def levelText : Web.Level → String
  | .read => "read" | .write => "write" | .admin => "admin"

/-- As OAuth writes it, but with commas. -/
def scopeText (s : Web.Scope) : String :=
  ",".intercalate (levelText s.level :: s.projects.map ("project:" ++ ·))

def anyScope : Gen Web.Scope := do
  let level ← pick [.read, .write, .write, .admin]
  let projects ← if ← chance 50 then pure [] else upTo 3 (pick ["a", "b", "c"])
  return ⟨level, projects⟩

def scopeCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 400 do
    let asked ← anyScope
    let granted ← anyScope
    let need ← pick [Web.Level.read, .write, .admin]
    let project ← pick [none, some "a", some "b"]
    out := out ++ [s!"{scopeText asked} {scopeText granted} {some' scopeText (Web.approve asked granted)} " ++
      s!"{levelText need} {some' id project} {asked.allows need project}"]
  return "\n".intercalate out ++ "\n"

def requestCases : Gen String := do
  let mut out : List String := []
  let site : Web.Site := ⟨"box.ts.net:5080", "https://box.ts.net:5080"⟩
  let header (h : Option (Option String)) := match h with
    | none => "none"
    | some none => "bad"
    | some (some v) => "=" ++ v
  for _ in List.range 600 do
    let host ← pick [some site.authority, some site.authority, some site.authority,
      some site.authority, some "box.ts.net", some "evil.example", none]
    let origin ← pick [none, none, some (some site.origin), some (some site.origin),
      some (some "https://evil.example"), some (some "null"), some none, some (some "")]
    let authorization ← pick [none, none, none, some (some "Bearer t1"), some (some "bearer  t2 "),
      some (some "Basic t3"), some (some "Bearer"), some (some ""), some none]
    let cookies ← upTo 3 (pick ["__Host-ownlab-session=s1", "a=b; __Host-ownlab-session=s2",
      "__Host-ownlab-sessions=s3", "__Host-ownlab-session", "x__Host-ownlab-session=s4",
      "a=1;__Host-ownlab-session=s5 ; __Host-ownlab-session=s6", "", "__Host-ownlab-session="])
    let r : Web.Request := {
      host, origin, authorization, cookies
      writes := ← chance 60
      upgrade := ← chance 20
      path := ← pick ["/api/v1/info", "/auth/logout", "/oauth/token", "/oauth", "/mcp", "/mcp/x"] }
    let verdict := match Web.check site r with
      | .answered => "ok" | .misdirected => "misdirected" | .crossOrigin => "cross-origin"
    out := out ++ ["\t".intercalate [if r.writes then "POST" else "GET", toString r.upgrade, r.path,
      some' ("=" ++ ·) host, header origin, header authorization, commas (cookies.map ("=" ++ ·)), verdict,
      some' ("=" ++ ·) r.bearer, some' ("=" ++ ·) r.session]]
  return "\n".intercalate out ++ "\n"

def tokenText : SignIn.Token → String
  | .one n => s!"{n}"
  | .refresh g n => s!"{g}.{n}"

/-- What happened, and the state that is left. -/
def signInCases : Gen String := do
  let mut out : List String := []
  let clients := [SignIn.cli, SignIn.cli, "https://a.example/c"]
  let keys := ["k1", "k2", "k3"]
  for k in List.range 60 do
    out := out ++ [s!"case {k}"]
    let mut s : SignIn.State := {}
    -- Everything that was ever handed out.
    let mut sessions : List Nat := []
    let mut tokens : List (String × SignIn.Token) := []
    let mut codes : List (Nat × String × String × String) := []
    let mut devices : List Nat := []
    for i in List.range 50 do
      let session ← pick (sessions.take 3 ++ sessions.take 2 ++ sessions.take 2 ++ [9999])
      let recent := tokens.take 4 ++ tokens.take 2 ++ tokens
      let (owner, token) ← pick (if recent.isEmpty then [(SignIn.cli, .one 9999)] else recent)
      let mut line := ""
      let given (r : Option (Nat × SignIn.Token)) := some' (fun (a, t) => s!"{a} {tokenText t}") r
      let handed (c : String) (r : Option (Nat × SignIn.Token)) (ts : List (String × SignIn.Token)) :=
        match r with
        | some (a, t) => (c, SignIn.Token.one a) :: (c, t) :: ts
        | none => ts
      let op ← pick ["wait", "wait", "login", "register", "register", "remove", "reset", "logout",
        "authorize", "authorize", "authorize", "code", "code", "device", "decide", "decide", "poll",
        "poll", "refresh", "refresh", "refresh", "refresh", "use", "use", "use", "signout"]
      -- Something to go on.
      let op := ["register", "register", "authorize", "code", "device", "decide", "poll"].getD i op
      if op == "wait" then
        let t ← pick [5, 5, 5, 45, 90, 90, 90, 700, 4000, 4000, 50000, 8000000]
        s := { s with now := s.now + t }
        line := s!"wait {t}"
      else if op == "login" then
        let key ← pick keys
        let (s', r) := SignIn.login s key
        s := s'
        sessions := r.toList ++ sessions
        line := s!"login {key} {some' toString r}"
      else if op == "register" then
        let key ← pick keys
        let via ← if i == 0 then pure none else pick [none, some session, some session, some session]
        let n := s.next
        let (s', r) := SignIn.register s key via
        s := s'
        if s.next > n then sessions := n :: sessions
        line := s!"register {key} {some' toString via} {if s.next > n then toString n else toString r}"
      else if op == "remove" then
        let key ← pick keys
        let (s', r) := SignIn.removePasskey s key
        s := s'
        line := s!"remove {key} {r}"
      else if op == "reset" then
        if ← chance 15 then
          s := SignIn.reset s
          line := "reset"
      else if op == "logout" then
        if ← chance 30 then
          s := SignIn.logout s session
          line := s!"logout {session}"
      else if op == "authorize" then
        let (client, verifier, redirect) ← pick (clients.flatMap fun c =>
          [(c, "v1", "http://127.0.0.1:1/"), (c, "v2", "http://127.0.0.1:2/")])
        let asked ← anyScope
        let granted ← if ← chance 85 then pure asked else anyScope
        let (s', r) := SignIn.authorize s session client asked granted verifier redirect
        s := s'
        codes := (r.toList.map fun n => (n, client, verifier, redirect)) ++ codes
        line := s!"authorize {session} {client} {scopeText asked} {scopeText granted} " ++
          s!"{verifier} {redirect} {some' toString r}"
      else if op == "code" then
        let (n, client, verifier, redirect) ← pick (codes.take 2 ++ codes.take 1 ++ codes.take 1 ++
          [(9999, SignIn.cli, "v1", "http://127.0.0.1:1/")])
        let client ← if ← chance 90 then pure client else pick clients
        let verifier ← if ← chance 90 then pure verifier else pure "v2"
        let redirect ← if ← chance 90 then pure redirect else pure "http://127.0.0.1:2/"
        let (s', r) := SignIn.tokenByCode s client n verifier redirect
        s := s'
        tokens := handed client r tokens
        line := s!"code {client} {n} {verifier} {redirect} {given r}"
      else if op == "device" then
        let asked ← anyScope
        match asked.normal with
        | none => pure ()
        | some asked =>
          let (s', n) := SignIn.startDevice s asked
          s := s'
          devices := n :: devices
          line := s!"device {scopeText asked} {n}"
      else if op == "decide" then
        let n ← pick (devices.take 2 ++ devices.take 1 ++ devices.take 1 ++ [9999])
        let granted ← pick [none, some ⟨.read, ["a"]⟩, some (⟨.read, []⟩ : Web.Scope), some ⟨.read, ["a"]⟩, some ⟨.write, ["b"]⟩]
        let (s', r) := SignIn.decide s session n granted
        s := s'
        line := s!"decide {session} {n} {some' scopeText granted} {r}"
      else if op == "poll" then
        let n ← pick (devices.take 2 ++ devices.take 1 ++ devices.take 1 ++ [9999])
        let what := match (SignIn.poll s n).2 with
          | .approved _ => "approved" | .pending => "authorization_pending"
          | .slowDown => "slow_down" | .denied => "access_denied" | .expired => "expired_token"
        let (s', r) := SignIn.tokenByDevice s n
        s := s'
        tokens := handed SignIn.cli r tokens
        line := s!"poll {n} {what} {given r}"
      else if op == "refresh" then
        -- Not an access token: that is no refresh token.
        let ts := tokens.filter fun (_, t) => match t with | .refresh _ _ => true | _ => false
        let (owner, token) ← pick (if ts.isEmpty then [(SignIn.cli, .refresh 9999 9999)]
          else ts.take 1 ++ ts.take 1 ++ ts.take 2 ++ ts.take 4)
        let client ← if ← chance 95 then pure owner else pick clients
        let (s', r) := SignIn.refresh s client token
        s := s'
        tokens := handed client r tokens
        line := s!"refresh {client} {tokenText token} {given r}"
      else if op == "use" then
        let mcp ← if ← chance 85 then pure (owner != SignIn.cli) else chance 50
        let (s', r) := SignIn.use s token mcp
        s := s'
        line := s!"use {tokenText token} {mcp} {some' scopeText r}"
      else if ← chance 30 then
        s := SignIn.signOut s token
        line := s!"signout {tokenText token}"
      if line != "" then
        let live := s.grants.filter (SignIn.live s)
        out := out ++ [line, s!"left {commas (s.passkeys.eraseDups.mergeSort fun a b => decide (a ≤ b))} " ++
          s!"{live.length} {(s.access.filter fun a => s.now < a.expires).length}"]
  return "\n".intercalate out ++ "\n"

/-! ## The DNS server's answers, and the uplink -/

def answerCases : Gen String := do
  let mut out : List String := []
  -- A network can have the name of another project.
  let projects := ["shop", "blog", "internal"]
  let workloads := ["web", "db", "s3", "ownlab"]
  for k in List.range 150 do
    out := out ++ [s!"case {k}"]
    let mut all : List Names.Instance := []
    for i in List.range (2 + (← below 6)) do
      let project ← pick projects
      let workload ← pick workloads
      let state ← pick ["up", "up", "up", "up", "up", "orphaned", "finished", "pending"]
      let networks ← pick [["default"], ["default"], ["shop"], ["blog", "default"], ["default", "back"], []]
      let nets ← (List.range networks.length).mapM fun j => do
        let ip6 := if ← chance 90 then some (2 ^ 125 + 256 * i + j + 1) else none
        return (⟨networks.getD j "", ip6⟩ : Names.Net)
      let name := s!"{workload}-{i}"
      all := all ++ [⟨name, project, workload, state != "finished", state == "orphaned",
        state != "pending", nets⟩]
      out := out ++ [s!"instance {name} {project} {workload} {state}" ++
        String.join (nets.map fun n => s!" {n.network}={some' ip6Text n.ip6}")]
    for _ in List.range 12 do
      let who ← pick (all.map (·.name) ++ ["tailnet", "tailnet"])
      let within ← pick (projects ++ ["default", "back"])
      let workload ← pick workloads
      let instance_ ← pick (all.map (·.name))
      -- Mostly an instance that is there, by its own project.
      let to ← pick' (all.map pure)
      let rel ← pick [[to.workload, to.project], [to.workload, to.project], [to.workload, "default"],
        [to.name, to.workload, to.project], [to.name, to.workload, to.project], [workload, within],
        [instance_, workload, within], [(all.getLast?.map (·.name)).getD "", workload, within],
        ["metadata"], ["uploads", "s3"], ["s3"], [], [workload], ["a", instance_, workload, within],
        ["x", "metadata"], ["Web", "shop"]]
      let name ← pick' [pure (rel ++ ["ownlab", "internal"]), pure (rel ++ ["ownlab", "internal"]),
        pure (rel ++ ["ownlab", "internal"]), pure (rel ++ ["ownlab", "internal"]),
        pure (rel ++ ["xownlab", "internal"]), pure ["example", "com"],
        pure (rel ++ ["ownlab", "internal", "ownlab", "internal"])]
      let answer := if who == "tailnet" then Names.tailnetAnswer all (fun _ _ => true) name
        else Names.instanceAnswer all (all.find? (·.name == who)) name (fun _ _ => none)
          (fun _ => true) false true
      let text := match answer with
        | .metadata => "169.254.169.254" | .s3 => "169.254.169.253" | .nxdomain => "nx"
        | .refused => "elsewhere" | .forward => "elsewhere"
        | .records ips => " ".intercalate (ips.map ip6Text)
      out := out ++ [s!"ask {who} {".".intercalate name} {text}"]
  return "\n".intercalate out ++ "\n"

def uplinkText : Uplink.Ip → String
  | .v4 n => ip4Text n
  | .v6 n => ip6Text n

def uplinkCases : Gen String := do
  let mut out : List String := []
  let edges4 := [0, 2 ^ 24, 127 * 2 ^ 24, 128 * 2 ^ 24, Uplink.ip4 169 254 0 0, Uplink.ip4 169 255 0 0,
    Uplink.ip4 224 0 0 0, Uplink.ip4 240 0 0 0, 2 ^ 32 - 1, Uplink.ip4 100 100 100 100,
    Uplink.upstreamDns, Uplink.ip4 169 254 169 254, Uplink.ip4 192 168 1 1]
  let edges6 := [0, 1, 0xff * 2 ^ 120, 0xfe80 * 2 ^ 112, 0xfec0 * 2 ^ 112, 0xfe00 * 2 ^ 112,
    0xfd7a115ca1e0 * 2 ^ 80 + 0x53, 0x2001 * 2 ^ 112, 2 ^ 32 * 2 ^ 16]
  let any : Gen Uplink.Ip := do
    let near (n top : Nat) : Gen Nat := do return min (n + (← pick [0, 1, 2, 256]) - (← pick [0, 1, 1])) (top - 1)
    let four ← near (← pick edges4) (2 ^ 32)
    let six ← near (← pick edges6) (2 ^ 128)
    pick [.v4 four, .v4 four, .v6 (0xffff * 2 ^ 32 + four), .v6 six, .v6 six]
  for _ in List.range 1500 do
    let ip ← any
    let host ← upTo 3 (pick [Uplink.Ip.v4 (Uplink.ip4 192 168 1 1), .v6 (0x2001 * 2 ^ 112 + 1), .v4 1])
    let dst ← pick [ip, ip, ip, ip, .v4 Uplink.upstreamDns, .v6 (0xffff * 2 ^ 32 + Uplink.upstreamDns)]
    let port ← pick [53, 53, 443]
    let ns ← pick [none, some (Uplink.Ip.v4 (Uplink.ip4 192 168 1 1)), some (.v4 (Uplink.ip4 127 0 0 53))]
    let target := Uplink.resolve (dst, port) ns host
    out := out ++ [s!"{uplinkText dst} {port} {some' uplinkText ns} {commas (host.map uplinkText)} " ++
      some' (fun t => s!"{uplinkText t.1} {t.2}") target]
  return "\n".intercalate out ++ "\n"

/-! ## The trash -/

def trashCases : Gen String := do
  let mut out : List String := []
  let places := ["v:a", "v:b", "b:a", "b:b"]
  let ids := List.range 24
  let data (d : Option Trash.Data) := match d with | some d => toString d | none => "-"
  for k in List.range 50 do
    out := out ++ [s!"case {k}"]
    let mut w := Trash.World.empty
    -- The names that entries had, and what they are.
    let mut names : List (Trash.Id × Trash.Place) := []
    for n in ids do
      let state (names : List (Trash.Id × Trash.Place)) (w : Trash.World) :=
        ",".intercalate (places.map fun p =>
          s!"{p}={if w.live p then "live" else "none"}={data (w.disk (.at p))}") ++ " " ++
        ",".intercalate ((names.map fun (i, p) => (toString i, i, p)).mergeSort
            (fun a b => decide (a.1 ≤ b.1)) |>.filterMap fun (_, i, p) =>
          (w.trash i).map fun at_ => s!"{i}/{p}/{at_.getD "-"}/{data (w.disk (.trash i))}")
      let p ← pick places
      let live := places.filter w.live
      let entries := names.filter fun (i, _) => (w.trash i).isSome
      let i ← pick (entries.map (·.1) ++ (if entries.isEmpty then [999] else []))
      -- An entry is restored as what it was.
      let kind := ((names.lookup i).getD "v:a").take 2
      let to ← pick (places.filter fun p => p.take 2 == kind)
      let op ← pick ["create", "create", "create", "write", "write", "write", "write", "delete",
        "delete", "delete", "replace", "restore", "restore", "restore", "purge"]
      let held := live.filter fun p => ids.any fun i => w.trash i == some (some p)
      let q ← if ¬held.isEmpty ∧ (← chance 60) then pick held
        else if live.isEmpty then pure p else pick live
      let (line, steps) :=
        if op == "create" ∧ !w.live p then (s!"create {p}", Trash.create ids w p)
        else if live.isEmpty then ("", [])
        else if op == "write" then
          (s!"write {q} {n}", (if q.startsWith "v" then Trash.makeWay ids w q else []) ++ [.write q n])
        else if op == "delete" then (s!"delete {q} {n}", Trash.delete ids w q n false)
        else if op == "replace" ∧ q.startsWith "v" then
          (s!"replace {q} {n}", Trash.delete ids w q n true)
        else if entries.isEmpty then ("", [])
        else if op == "restore" then
          (s!"restore {i} {to} {if w.live to then "exists" else "ok"}", Trash.restore ids w i to)
        else if op == "purge" then (s!"purge {i}", Trash.purge w i)
        else ("", [])
      if line == "" then continue
      if op == "delete" ∨ op == "replace" then names := (n, q) :: names
      if (← chance 45) ∧ 1 < steps.length then
        w := Trash.run w (steps.take (1 + (← below (steps.length - 1))))
        out := out ++ [s!"crash {state names w}"]
        -- Some requests can come before what is left over is seen to: as when moving it failed.
        if ← chance 60 then
          w := Trash.run w (Trash.recover ids w)
          out := out ++ ["recover", s!"left {state names w}"]
      else
        w := Trash.run w steps
        out := out ++ [line, s!"left {state names w}"]
  return "\n".intercalate out ++ "\n"

/-! ## Which instances run -/

def reconcileCases : Gen String := do
  let mut out : List String := []
  for k in List.range 400 do
    let replicas ← pick [1, 1, 2, 3]
    let completed ← pick' [pure none, pure none, pure (some (2, none)),
      return some (← pick [1, 2, 2, 2], some (← pick [[], [0], [1], [0, 2]]))]
    let w : Reconcile.Workload := {
      gen := 2, replicas, completed
      stopped := ← chance 12
      job := ← chance 12
      restart := ← pick [.always, .onFailure, .onFailure, .never] }
    let now := 1000
    let l ← (List.range (← below 5)).mapM fun n => do
      let i : Reconcile.Inst := {
        name := s!"i{n}"
        slot := ← pick [some 0, some 0, some 1, some 2, some 3]
        gen := ← pick [1, 2, 2, 2, 2]
        live := ← chance 35
        stopRequested := ← chance 25
        timedOut := ← chance 15
        ok := ← chance 40
        restarts := ← pick [0, 0, 1, 2, 5, 6, 40]
        finishedAt := ← pick [940, 941, 968, 969, 996, 997, 998, 999, 1000] }
      return i
    let (stop, forget) := Reconcile.excess w l
    out := out ++ [s!"case {k}",
      s!"workload {w.gen} {w.replicas} {w.stopped} {w.job} " ++
        (match w.restart with | .always => "always" | .onFailure => "on-failure" | .never => "never") ++
        s!" {some' (fun (g, l) => s!"{g}/{match l with | none => "all" | some l => commas (l.map toString)}") w.completed}"]
    out := out ++ l.map fun i =>
      s!"instance {i.name} {some' toString i.slot} {i.gen} {i.live} {i.stopRequested} {i.timedOut} " ++
        s!"{i.ok} {i.restarts} {i.finishedAt}"
    out := out ++ [s!"now {now}", s!"stop {commas (stop.map (·.name))}",
      s!"forget {commas (forget.map (·.name))}"]
    out := out ++ (List.range w.desired).map fun s =>
      s!"slot {s} " ++ match Reconcile.slotAction w s l now with
        | .keep => "keep" | .stop i => s!"stop {i.name}" | .start r => s!"start {r}"
        | .complete i => s!"complete {i.name}"
  return "\n".intercalate out ++ "\n"

def jobCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 300 do
    let since := 1000
    let next ← pick [some 1001, some 1060, some 2000, none]
    let job ← pick [none, some ⟨since, next⟩, some ⟨since, next⟩, some ⟨since, next⟩]
    let now ← pick [0, 939, 940, 941, 1000, 1001, 1059, 1060, 1061, 1999, 2000, 2001, 5000]
    let jobText := some' (fun (j : Reconcile.Job) => s!"{j.since}/{some' toString j.next}") job
    out := out ++ [s!"due {jobText} {now} {some' toString (Reconcile.dueAt job now)}"]
  for _ in List.range 100 do
    let runs ← (List.range (← below 8)).mapM fun n => return (s!"r{n}", ← chance 30)
    let keep ← below 6
    out := out ++ [s!"runs {commas (runs.map fun (r, live) => if live then r ++ "*" else r)} {keep} " ++
      commas ((Reconcile.outdated runs keep).map (·.1))]
  return "\n".intercalate out ++ "\n"

/-! ## Old backups, and volumes that grow -/

def upkeepCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 150 do
    let all ← (List.range (← below 14)).mapM fun n => do
      let b : Upkeep.Backup := {
        id := s!"b{n}"
        db := ← pick ["a", "a", "a", "b"]
        scheduled := ← chance 85
        status := ← pick [.succeeded, .succeeded, .failed, .failed, .failed, .running]
        started := ← below 20 }
      return b
    let keep ← below 5
    let text (b : Upkeep.Backup) := s!"{b.id}/{b.db}/{if b.scheduled then "schedule" else "manual"}/" ++
      s!"{match b.status with | .running => "running" | .succeeded => "succeeded" | .failed => "failed"}/{b.started}"
    out := out ++ [s!"backups {commas (all.map text)} {keep} " ++
      commas ((Upkeep.outdated all "a" keep).map (·.id))]
  for _ in List.range 100 do
    let disk := 512 * (← pick [0, 1, 8, 16])
    let wanted := disk + (← pick [0, 1, 511, 512, 513, 5000]) - (← pick [0, 0, 1, 512, 600])
    out := out ++ [s!"grow {disk} {wanted} {some' toString (Upkeep.outgrown disk wanted)}"]
  return "\n".intercalate out ++ "\n"

/-! ## The metadata service -/

def metadataCases : Gen String := do
  let mut out : List String := []
  let projects := ["shop", "blog"]
  let workloads := ["web", "db"]
  let secrets := ["key", "token"]
  let grantText (b : String × Bool × Bool) :=
    s!"{b.1}/{if b.2.1 && b.2.2 then "read-write" else if b.2.1 then "read" else "write"}"
  for k in List.range 60 do
    out := out ++ [s!"case {k}"]
    let mut specs : List ((String × String) × Metadata.Spec) := []
    let mut values : List ((String × String) × String) := []
    for p in projects do
      for n in secrets do
        if ← chance 80 then
          values := values ++ [((p, n), s!"{p}-{n}")]
          out := out ++ [s!"value {p} {n} {p}-{n}"]
      for w in workloads do
        if ← chance 80 then
          let granted ← secrets.filterM fun _ => chance 50
          let buckets ← [("a", true, false), ("b", false, true), ("c", true, true)].filterM fun _ => chance 50
          specs := specs ++ [((p, w), ⟨granted, buckets⟩)]
          out := out ++ [s!"workload {p} {w} {commas granted} {commas (buckets.map grantText)}"]
    let mut all : List Metadata.Instance := []
    for i in List.range (2 + (← below 4)) do
      let project ← pick projects
      let workload ← pick workloads
      let state ← pick ["up", "up", "up", "up", "orphaned", "finished"]
      -- One that has finished had an address that is given out again.
      let first := if state == "finished" then 1 else i + 1
      let ips := first :: (if ← chance 30 then [i + 101] else [])
      let name := s!"{workload}-{i}"
      all := all ++ [⟨name, project, workload, state != "finished", state == "orphaned", ips⟩]
      out := out ++ [s!"instance {name} {project} {workload} {state} {commas (ips.map ip4Text)}"]
    let state : Metadata.State := {
      instances := all
      spec := fun p w => specs.lookup (p, w)
      secret := fun p n => values.lookup (p, n) }
    for ip in all.flatMap (·.ips) ++ [99] do
      for n in secrets do
        out := out ++ [s!"secret {ip4Text ip} {n} {some' id (state.askSecret ip n)}"]
    for name in all.map (·.name) ++ ["gone"] do
      let left ← pick [0, 5, 5, 5]
      let answer := match state.credential [⟨"key", name, 100 + left⟩] "key" 100 with
        | none => "none"
        | some (p, buckets) => s!"{p} {commas (buckets.map grantText)}"
      out := out ++ [s!"session {name} {left} {answer}"]
  return "\n".intercalate out ++ "\n"

def sessionCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 200 do
    let peer ← pick [1, 2, 3]
    let forwarded ← chance 15
    let token ← pick' [pure none, do
      return some (⟨← pick [-100, -1, 100, 100, 100], ← pick [peer, peer, peer, 2], ← chance 80⟩ : Metadata.Token),
      do return some ⟨100, peer, true⟩]
    let r : Metadata.Request := ⟨peer, forwarded, token⟩
    let text := some' (fun (t : Metadata.Token) => s!"{t.expires}/{ip4Text t.ip}/{t.signed}") token
    out := out ++ [s!"use {ip4Text peer} {forwarded} {text} {(Metadata.authorize r 0).isSome}"]
    let ttl ← pick [-1, 0, 1, 21600, 21601]
    out := out ++ [s!"create {ip4Text peer} {forwarded} {ttl} {(Metadata.create r ttl 0).isSome}"]
  return "\n".intercalate out ++ "\n"

/-! ## Image layers -/

instance : Inhabited Layers.What := ⟨.node .file⟩

def layerCases : Gen String := do
  let mut out : List String := []
  let names := ["a", "b"]
  let slashes (p : List String) := "/".intercalate p
  let paths := names.flatMap fun a => [a] :: names.flatMap fun b => [a, b] :: names.map ([a, b, ·])
  -- Links can lead deeper.
  let deeper (ps : List (List String)) := names.map ([·]) ++ ps.flatMap fun p => names.map (p ++ [·])
  let deep := deeper (deeper (deeper paths))
  for k in List.range 1000 do
    out := out ++ [s!"case {k}"]
    let mut layers : List (List Layers.Entry) := []
    for _ in List.range (1 + (← below 3)) do
      out := out ++ ["layer"]
      let mut entries : List Layers.Entry := []
      for _ in List.range (1 + (← below 5)) do
        let path ← pick' [pure [← pick names], pure [← pick names], pick paths]
        let marked ← pick [path.getLast!, path.getLast!, path.getLast!, path.getLast!,
          ".wh." ++ path.getLast!, ".wh..wh..opq"]
        let target ← pick [["a"], ["b"], ["b", "a"], ["..", "a"], ["..", "a", "b"], ["..", "..", "b"]]
        let absolute ← chance 30
        let (what, text) ← pick' [pure (.node .file, "file"), pure (.node .dir, "dir"), pure (.node .dir, "dir"),
          pure (.node .dir, "dir"), pure (.node (.symlink absolute target), s!"link:{if absolute then "/" else ""}{slashes target}"),
          do let t ← pick (paths ++ names.map ([·]) ++ names.map ([·])); return (.hard t, s!"hard:{slashes t}")]
        let (what, text) := if ← chance 25 then
            (.node (.symlink absolute target), s!"link:{if absolute then "/" else ""}{slashes target}")
          else (what, text)
        let (what, text) := if marked.startsWith ".wh." then (.node .file, "file") else (what, text)
        entries := entries ++ [⟨path.dropLast, marked, what⟩]
        out := out ++ [s!"{slashes (path.dropLast ++ [marked])} {text}"]
      layers := layers ++ [entries]
    match Layers.merge (fun _ => none) 0 layers with
    | none => out := out ++ ["= error"]
    | some fs => for p in deep do
      if let some n := fs p then
        let what := match n.kind with
          | .dir => "dir"
          | .file => s!"{n.content.1}.{n.content.2}"
          | .symlink absolute target => s!"link:{if absolute then "/" else ""}{slashes target}"
        out := out ++ [s!"= {slashes p} {what}"]
  return "\n".intercalate out ++ "\n"

/-! ## The registry -/

def registryCases : Gen String := do
  let mut out : List String := []
  let slashes (p : List String) := "/".intercalate p
  for _ in List.range 500 do
    let repo ← times (1 + (← below 3)) (pick ["a", "blobs", "uploads", "manifests", "tags", "list"])
    let rest ← pick [["tags", "list"], ["manifests", "v1"], ["manifests", "list"], ["manifests", "sha256:0"],
      ["blobs", "sha256:0"], ["blobs", "uploads"], ["blobs", "uploads", ""], ["blobs", "uploads", "id"],
      ["blobs", "id"], ["v1"], [""], []]
    let parts := repo ++ rest
    let text := match Registry.route parts with
      | none => "none"
      | some (.tags r) => s!"tags {slashes r}"
      | some (.manifest r x) => s!"manifest {slashes r} {x}"
      | some (.blob r x) => s!"blob {slashes r} {x}"
      | some (.uploads r) => s!"uploads {slashes r}"
      | some (.upload r x) => s!"upload {slashes r} {x}"
    out := out ++ [s!"route {slashes parts} {text}"]
  for _ in List.range 200 do
    let repos := [["a"], ["a", "b"], ["ab"], ["a", "b", "c"], ["b"]]
    let patterns ← upTo 2 (pick' [pure (Registry.Pattern.all, "*"),
      do let r ← pick repos; return (.exact r, slashes r),
      do let r ← pick repos; return (.under r, slashes r ++ "/*"),
      do let r ← pick repos; return (.under r, slashes r ++ "/*")])
    let g : Registry.Grant := ⟨← chance 50, patterns.map (·.1)⟩
    let repo ← pick repos
    out := out ++ [s!"may {g.push} {commas (patterns.map (·.2))} {slashes repo} {g.may repo false} {g.may repo true}"]
  let refs : List (String × List String × List String) :=
    [("m1", ["x", "y"], []), ("m2", ["y", "z"], []), ("m3", ["x"], []), ("i", [], ["m1", "m3"])]
  let look (d : String) := (refs.lookup d).getD ([], [])
  let R : Registry.Refs String := ⟨fun d => (look d).1, fun d => (look d).2⟩
  for k in List.range 150 do
    out := out ++ [s!"case {k}"]
    let mut s : Registry.Store String String String := .empty
    let repos := ["a", "a/b", "c"]
    for _ in List.range (4 + (← below 25)) do
      let repo ← pick repos
      let m ← pick ["m1", "m2", "m3", "m3", "i"]
      let tag ← pick ["v1", "v2"]
      let (op, text) : Registry.Op String String String × String ← pick' [
        do let d ← pick ["x", "y", "z"]; return (.upload repo d, s!"upload {repo} {d}"),
        do let d ← pick ["x", "y", "z"]; return (.upload repo d, s!"upload {repo} {d}"),
        do let d ← pick ["x", "y", "z"]; return (.upload repo d, s!"upload {repo} {d}"),
        do let d ← pick ["x", "y", "z"]; let f ← pick repos; return (.mount repo f d, s!"mount {repo} {f} {d}"),
        pure (.put repo (some tag) m, s!"put {repo} {tag} {m}"),
        pure (.put repo (some tag) m, s!"put {repo} {tag} {m}"),
        pure (.put repo none m, s!"put {repo} - {m}"),
        pure (.untag repo tag, s!"untag {repo} {tag}"),
        pure (.delete repo m, s!"delete {repo} {m}"),
        pure (.gc [], "gc old"),
        do return if ← chance 50 then (.gc [], "gc old") else (.gc s.blobs, "gc young")]
      s := Registry.step R s op
      out := out ++ [text]
      if (← chance 30) then
        for r in repos do
          let blobs := ["x", "y", "z"].filter (s.hasBlob r)
          let manifests := ["i", "m1", "m2", "m3"].filter fun m => (r, m) ∈ s.revisions
          let tags := ["v1", "v2"].filterMap fun t => (s.tags.lookup (r, t)).map fun m => s!"{t}:{m}"
          out := out ++ [s!"= {r} {commas blobs} {commas manifests} {commas tags}"]
  return "\n".intercalate out ++ "\n"

/-! ## Clients nobody registered -/

def urlText (u : Clients.Url) : String :=
  let login := match u.password with
    | some p => s!"{u.user}:{p}@"
    | none => if u.user = "" then "" else s!"{u.user}@"
  s!"{u.scheme}://{login}{u.host}" ++ (u.port.elim "" (s!":{·}")) ++ u.path ++
    (u.query.elim "" (s!"?{·}")) ++ (u.fragment.elim "" (s!"#{·}"))

def clientCases : Gen String := do
  let mut out : List String := []
  let url : Gen Clients.Url := do return {
    scheme := ← pick ["http", "http", "https"]
    user := ← pick ["", "", "", "", "", "", "me"]
    password := ← pick [none, none, none, none, none, none, none, some "x"]
    host := ← pick ["localhost", "localhost", "127.0.0.1", "[::1]", "app.example.com", "localhost.example.com"]
    port := ← pick [none, none, some 3118, some 9]
    path := ← pick ["/callback", "/callback", "/other"]
    query := ← pick [none, none, none, some "x=1"]
    fragment := ← pick [none, none, none, none, some "x"] }
  for _ in List.range 600 do
    let published ← times (1 + (← below 3)) url
    -- Mostly one that was published, more or less.
    let r ← pick' (published.map pure)
    let other ← url
    let asked ← pick' [pure r, pure { r with port := other.port }, pure { r with port := other.port },
      pure { r with host := other.host }, pure { r with fragment := none, user := "", password := none },
      pure { r with fragment := none, user := "", password := none, port := some 9 },
      pure { r with query := other.query }, pure { r with scheme := other.scheme }, url]
    out := out ++ [s!"redirect {commas (published.map urlText)} {urlText asked} {Clients.allows published asked}"]
  let edges4 := [Uplink.ip4 10 0 0 0, Uplink.ip4 11 0 0 0, Uplink.ip4 172 16 0 0, Uplink.ip4 172 32 0 0,
    Uplink.ip4 192 168 0 0, Uplink.ip4 192 169 0 0, Uplink.ip4 100 64 0 0, Uplink.ip4 100 128 0 0,
    Uplink.ip4 127 0 0 0, Uplink.ip4 128 0 0 0, Uplink.ip4 169 254 0 0, Uplink.ip4 169 255 0 0,
    Uplink.ip4 1 0 0 0, Uplink.ip4 224 0 0 0, 2 ^ 32 - 1, Uplink.ip4 192 0 0 0, Uplink.ip4 192 0 1 0,
    Uplink.ip4 192 0 2 0, Uplink.ip4 192 0 3 0, Uplink.ip4 198 18 0 0, Uplink.ip4 198 20 0 0,
    Uplink.ip4 198 51 100 0, Uplink.ip4 198 51 101 0, Uplink.ip4 203 0 113 0, Uplink.ip4 203 0 114 0]
  let edges6 := [1, 0x2000 * 2 ^ 112, 0x4000 * 2 ^ 112, 0x2002 * 2 ^ 112, 0x2003 * 2 ^ 112,
    0x2001 * 2 ^ 112, 0x20010001 * 2 ^ 96, 0x20010db8 * 2 ^ 96, 0x20010db9 * 2 ^ 96, 0xfd7a115ca1e0 * 2 ^ 80 + 0x54]
  for n in edges4 do
    for n in [n - 1, n, n + 5] do
      let n := min n (2 ^ 32 - 1)
      for ip in [Uplink.Ip.v4 n, .v6 (0xffff * 2 ^ 32 + n)] do
        out := out ++ [s!"public {uplinkText ip} {Clients.isPublic ip}"]
  for n in edges6 do
    for n in [n - 1, n, n + 5] do
      out := out ++ [s!"public {ip6Text n} {Clients.isPublic (.v6 n)}"]
  return "\n".intercalate out ++ "\n"

def frameCases : Gen String := do
  let mut out : List String := []
  let hexBytes (b : List Nat) := hexBytes (b.map UInt8.ofNat)
  for _ in List.range 150 do
    let bytes := do times (← pick [0, 1, 2, 5, 300]) (below 256)
    let kind ← below 7
    let payload ← bytes
    let after ← bytes
    let sent := Clients.encode kind payload
    out := out ++ [s!"send {kind} {hexBytes payload} {hexBytes sent}"]
    let cut ← pick [0, 0, 1, 3]
    let huge ← chance 15
    let last ← pick [0, 1]
    let head := if huge then [kind, 0, 64, 0, last] else []
    let got := head ++ (sent ++ after).take ((sent ++ after).length - cut)
    let text := match Clients.read got with
      | none => "none"
      | some ((k, p), rest) => s!"{k} {hexBytes p} {rest.length}"
    out := out ++ [s!"read {hexBytes got} {text}"]
  return "\n".intercalate out ++ "\n"

/-! ## Snapshots -/

instance : Inhabited Snapshots.Op := ⟨.remove "gone"⟩

def snapshotCases : Gen String := do
  let mut out : List String := []
  let sorted (l : List String) := commas (l.mergeSort fun a b => decide (a ≤ b))
  for k in List.range 120 do
    out := out ++ [s!"case {k}"]
    let mut p : Snapshots.Project := ⟨[], [], [], [], 0⟩
    for (v, database) in [("data", ← chance 15), ("more", false)] do
      let size := 100 * (1 + (← below 9))
      p := { p with volumes := p.volumes ++ [⟨v, p.next, size, database, none⟩], next := p.next + 1 }
      out := out ++ [s!"volume {v} {size} {database}"]
    for (w, mounts) in [("api", ← pick [["data"], ["data", "more"]]), ("web", []), ("box", ← pick [[], ["more"]])] do
      let replicas ← if w == "web" then pick [1, 2, 3] else pure 1
      p := { p with workloads := p.workloads ++ [⟨w, mounts, replicas, 1, none, false, w == "box"⟩] }
      out := out ++ [s!"workload {w} {commas mounts} {replicas} {w == "box"}"]
    for i in List.range (4 + (← below 14)) do
      let some' (l : List String) := if l.isEmpty then pure "gone" else pick l
      let s ← some' (p.snapshots.map (·.name))
      let w ← some' (p.workloads.map (·.name))
      let take : Gen (Snapshots.Op × String) := do
        match p.workload w with
        | none => return (.remove "gone", "remove gone")
        | some o =>
          if !o.mounts.all fun m => p.volumes.any (·.name == m) then
            return (.remove "gone", "remove gone")
          let sizes := o.mounts.map fun m => (m, ((p.volumes.find? (·.name == m)).map (·.size)).getD 0)
          return (.take ⟨s!"s{i}", w, o.mounts, sizes, false, o.vm⟩, s!"take s{i} {w}")
      let used : Gen (Snapshots.Op × String) := do
        let waits := p.workloads.filterMap fun w => w.resume.map fun r => (w.name, w.generation, r)
        let (n, g, s, slots) ← pick (("gone", 1, "gone", [0]) :: waits ++ waits ++ waits)
        let slot ← pick [slots.headD 0, slots.headD 0, slots.headD 0, 1, 2]
        let g ← pick [g, g, g, g, g + 1]
        return (.used n g slot s, s!"used {n} {g} {slot} {s}")
      let (op, text) ← pick' [take, take,
        do let u ← pick [[], [], ["data"], ["more"]]; return (.restore u s, s!"restore {s} {commas u}"),
        pure (.restore [] s, s!"restore {s} none"),
        do let new ← pick ["f1", "f2", "api"]; return (.fork s new, s!"fork {s} {new}"),
        pure (.delete s, s!"delete {s}"), pure (.delete s, s!"delete {s}"), used, used, used,
        -- A volume is for one instance only.
        do let n ← pick [1, 2, 3]; return (.scale "web" n, s!"scale web {n}"),
        do if ← chance 40 then return (.remove w, s!"remove {w}") else used,
        do let m ← pick (["data"] :: ["more"] :: (p.workload w).toList.map (·.mounts))
           return (.change w m, s!"change {w} {commas m}"),
        pure (.boot w, s!"boot {w}"),
        do let v ← pick ["data", "more", "f1-data"]; return (.fill v, s!"fill {v}"),
        do let v ← pick ["more", "f1-data"]; return (.discard v, s!"discard {v}")]
      let done := Snapshots.step p op
      p := done.getD p
      let volumes (l : List Snapshots.Volume) := sorted (l.map fun v => s!"{v.name}:{v.size}:{opt (fun (s, n) => s!"{s}/{n}") v.source}")
      let workloads := sorted (p.workloads.map fun w =>
        let resume := match w.resume with
          | none => "-"
          | some (s, slots) => s!"{s}:{"+".intercalate (slots.map toString)}{if w.afresh then "!" else ""}"
        s!"{w.name}/{"+".intercalate w.mounts}/{w.replicas}/{w.generation}/{resume}")
      out := out ++ [text, s!"= {if done.isSome then "done" else "refused"} {volumes p.volumes} " ++
        s!"{volumes p.trash} {workloads} {sorted (p.snapshots.map (·.name))}"]
  return "\n".intercalate out ++ "\n"

/-! ## Virtual machines -/

/-- One line of what a VM is to be, and one of what it is, for the old and the new. -/
def vmmCases : Gen String := do
  let mut out : List String := []
  let pairsText (l : List (String × String)) := commas (l.map fun (a, b) => s!"{a}={b}")
  let specText (s : Vmm.Spec) :=
    s!"{s.cpus} {s.memory} {opt (fun (a, b) => s!"{a}:{b}") s.hotplug} {s.kernel} {pairsText s.disks} " ++
    s!"{pairsText s.nets} {opt (fun (a, b) => s!"{a}:{b}") s.vsock} {s.serial} {s.console} " ++
    s!"{commas s.read} {opt id s.snapshots}"
  let configText (c : Vmm.Config) :=
    s!"{c.cpus} {c.maxCpus} {c.memory} {c.room} {c.kernel} " ++
    s!"{commas (c.disks.map fun d => s!"{d.serial}={d.path}={d.queues}")} " ++
    s!"{commas (c.nets.map fun n => s!"{n.tap}={n.mac}={n.queues}")} " ++
    s!"{opt (fun (a, b) => s!"{a}:{b}") c.vsock} {c.serial} {c.console} " ++
    s!"{commas (c.rules.map fun (a, b) => s!"{a}={b}")} {c.landlock} {c.multiQueue}"
  for k in List.range 300 do
    let serials ← pick [["root", "scratch"], ["root", "scratch", "vol-0"], ["root", "vol-0", "vol-1"]]
    let nets ← below 3
    let hasVsock ← chance 60
    let spec (at' : String) (serials : List String) (nets : Nat) : Gen Vmm.Spec := do
      let cpus ← pick [1, 1, 2, 3, 8, 9, 40]
      let memory ← pick [128, 512, 1000, 4096]
      let most := (← pick [1, 4, 64], ← pick [128, 512, 700, 8000, 31999])
      let hotplug := if ← chance 70 then some most else none
      let cid ← pick [3, 4, 5]
      return ⟨cpus, memory, hotplug, s!"/{at'}/kernel", serials.map fun s => (s, s!"/{at'}/{s}"),
        (List.range nets).map fun i => (s!"{at'}-{i}", s!"mac-{at'}-{i}"),
        if hasVsock then some (cid, s!"/{at'}/vsock") else none,
        s!"/{at'}/serial", s!"/{at'}/console", ← pick [[], [s!"/{at'}/base"]],
        ← pick [none, some s!"/{at'}/staging"]⟩
    let old ← spec "old" serials nets
    let others ← pick [serials, serials.reverse, serials.reverse, ["root", "scratch"], ["root", "x", "vol-0"]]
    let new ← spec "new" others (← pick [nets, nets, nets, nets, 1])
    out := out ++ [s!"case {k}", specText old, specText new, configText old.config,
      opt configText (Vmm.adapt old.config new.config)]
  return "\n".intercalate out ++ "\n"

/-! ## The tailnet -/

def tailnetCases : Gen String := do
  let mut out : List String := []
  for k in List.range 60 do
    out := out ++ [s!"case {k}"]
    let mut t : Tailnet.State String := .empty
    for _ in List.range 5 do
      let peers ← times (← below 4) do
        let name ← pick ["nas.tail1.ts.net.", "Laptop.tail1.ts.net", "nas.other.ts.net.", "", "."]
        let ips ← times (← below 4) do
          pick [(false, "100.64.0.7"), (true, "fd7a::7"), (true, "fd7a::8"), (false, "bad")]
        return (⟨name, ips, ← pick [[], ["tag:nas"], ["tag:nas", "tag:web"]]⟩ : Tailnet.Peer)
      let s : Tailnet.Status := ⟨← pick ["Beast.tail1.ts.net.", "beast-1.tail1.ts.net", ""], peers,
        ← pick [[], ["a"], ["a"], ["b"], ["a", "b"], ["bad", "a"]]⟩
      t := t.update (·.filter (· != "bad")) s
      out := out ++ [s!"{opt id (if s.self == "" then none else some s.self)} {commas s.caps} " ++
          commas (peers.map fun p =>
            s!"{p.name}|{"+".intercalate (p.ips.map (·.2))}|{"+".intercalate p.tags}"),
        s!"{opt id (if t.host == "" then none else some t.host)} {commas t.outbound} " ++
          commas (t.devices.map fun d => s!"{d.name}|{d.ip6}|{"+".intercalate d.tags}")]
  return "\n".intercalate out ++ "\n"

/-! ## Images -/

/-- Lines of what there is, what is used, and what garbage collection leaves. -/
def imageCases : Gen String := do
  let mut out : List String := []
  let names := ["alpine", "web", "db"]
  let urls := ["https://a", "https://b", "https://c"]
  let ids := ["aa", "bb", "cc", "dd.partial"]
  let some' (l : List String) : Gen (List String) := l.filterM fun _ => chance 60
  let few (l : List String) : Gen (List String) := l.filterM fun _ => chance 30
  let age : Gen Nat := pick [0, 5, 9, 11, 50, 50]
  for k in List.range 200 do
    let s : Images.Store := {
      refs := ← (← some' names).mapM fun n => return ⟨n, ← pick ids, ← age⟩
      images := ← (← some' ids).mapM fun i => return ⟨i, ← age⟩
      bases := ← (← some' urls).mapM fun u => return ⟨u, ← age⟩ }
    let u : Images.Used := {
      names := (← few names) ++ (← few urls)
      digests := ← few ["aa", "bb", "cc"]
      disks := ← upTo 2 do
        if ← chance 15 then return .unreadable
        else return .on (← pick ["here", "before"]) (← pick urls) }
    let new := Images.gc u 10 s
    let removed := s.images.length - new.images.length + (s.bases.length - new.bases.length)
    out := out ++ [s!"case {k}",
      s!"{commas (s.refs.map fun r => s!"{r.name}={r.digest}={r.age}")} " ++
        s!"{commas (s.images.map fun i => s!"{i.id}={i.age}")} " ++
        commas (s.bases.map fun i => s!"{i.id}={i.age}"),
      s!"{commas u.names} {commas u.digests} " ++
        commas (u.disks.map fun | .unreadable => "unreadable" | .on dir file => s!"{dir}:{file}"),
      s!"{commas (new.refs.map (·.name))} {commas (new.images.map (·.id))} " ++
        s!"{commas (new.bases.map (·.id))} {if Images.readable u then toString removed else "failed"}"]
  return "\n".intercalate out ++ "\n"

/-! ## User-data -/

/-- The user's data, ownlab's, and both as one document, in hex. -/
def cloudInitCases : Gen String := do
  let mut out := ""
  let bytes (s : String) : List Char := s.toUTF8.toList.map fun b => Char.ofNat b.toNat
  let hexText (s : List Char) : String := "x" ++ String.join (s.map fun c =>
    (if c.toNat < 16 then "0" else "") ++ hex c.toNat)
  let boundary := "==ownlab-user-data=="
  for _ in List.range 150 do
    let first ← pick ["", "#!/bin/sh\n", "#cloud-config\n", "\n", "MIME-Version: 1.0\n",
      "content-type: multipart/mixed; boundary=\"B\"\n", "Subject: x\n"]
    let more ← upTo 5 (pick ["a", "echo hi\n", "\n", "é🦀", "\r\n", "--B\n", s!"--{boundary}\n",
      s!"{boundary}==", "mime-version: 1.0\n", "--", "="])
    let user := bytes (first ++ String.join more)
    let ownlab := bytes (String.join (← upTo 4 (pick ["#cloud-config\n", "k: é\n", "ab", "c"])))
    out := out ++ s!"{hexText user} {hexText ownlab} {hexText (CloudInit.combine user ownlab)}\n"
  return out

/-! ## The store -/

/-- What is done to the store, each followed by a line of all that is then in it. -/
def storeCases : Gen String := do
  let mut out : List String := []
  let projects := ["a", "a-b", "b"]
  let resources := ["a", "a-b", "w"]
  let ids := ["1", "2"]
  let recordText (r : Store.Record) := s!"{r.data}{if r.database then "d" else ""}"
  let keyText (k : Store.Text × Store.Text) := s!"{chars k.1}/{chars k.2}"
  for _ in List.range 20 do
    out := out ++ ["new"]
    let mut t : Store.Table := fun _ => none
    let mut have' : List (String × Store.Project) := []
    for _ in List.range 25 do
      let p ← pick projects
      let w ← pick resources
      let id ← pick ids
      let r : Store.Record := ⟨1 + (← below 3), false⟩
      match ← below 6 with
      | 0 | 1 =>
        let mut new : Store.Project := []
        for k in ["volume", "workload"] do
          for n in resources do
            if ← chance 45 then
              new := new ++ [((k.toList, n.toList), ⟨1 + (← below 3), ← chance 30⟩)]
        if ← chance 15 then new := []
        t := Store.save t p.toList ((have'.lookup p).getD []) new
        have' := (p, new) :: have'
        out := out ++ [s!"save {p} {commas (new.map fun e => s!"{keyText e.1}={recordText e.2}")}"]
      | 2 | 3 =>
        t := Store.addRun t p.toList w.toList id.toList r
        out := out ++ [s!"add {p} {w} {id} {r.data}"]
      | _ =>
        t := Store.updateRun t p.toList w.toList id.toList r
        out := out ++ [s!"update {p} {w} {id} {r.data}"]
      let resourceKeys := ["volume", "workload"].flatMap fun k => projects.flatMap fun p =>
        resources.map fun n => s!"{k}/{p}/{n}"
      let runKeys := projects.flatMap fun p => resources.flatMap fun n =>
        ids.map fun i => s!"run/{p}/{n}/{i}"
      let there := (resourceKeys ++ runKeys).filterMap fun k => (t k.toList).map (k, ·)
      -- Written out, as each change would otherwise ask all those before it, twice.
      t := fun k => there.lookup (chars k)
      out := out ++ [s!"> {commas (there.map fun (k, r) => s!"{k}={recordText r}")}"]
  return "\n".intercalate out ++ "\n"

/-! ## Renewing access -/

/-- What three processes that share a sign-in ask for, whether they get it, and how often
the daemon has made new tokens by then. -/
def renewalCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 25 do
    out := out ++ ["new"]
    let (s, tokens) := SignIn.issue { passkeys := ["k"] } ⟨SignIn.cli, ⟨.write, []⟩, "k"⟩
    let some (access, .refresh grant refresh) := tokens | continue
    let first := s.next
    let mut w : Renewal.World :=
      ⟨s, grant, refresh, access, s.now + SignIn.accessTtl, fun _ => some access⟩
    for _ in List.range 20 do
      match ← below 10 with
      | 0 | 1 | 2 =>
        w := Renewal.restart w
        out := out ++ ["restart"]
      | 3 =>
        w := { w with expires := 0 }
        out := out ++ ["old"]
      | _ =>
        let i ← below 3
        let lost ← chance 25
        let (v, ok) := Renewal.request w i lost
        let held := (List.range 3).map v.held
        w := { v with held := fun j => (held[j]?).join }
        out := out ++ [s!"request {i} {if lost then "lost" else "heard"} " ++
          s!"{if ok then "ok" else "failed"} {(w.daemon.next - first) / 2}"]
  return "\n".intercalate out ++ "\n"

/-! ## Mounts, logs, names in the registry -/

def mountCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 150 do
    let mut mounts : List Mounts.Mount := []
    for w in ["x", "y", "z"] do
      for _ in List.range (← below 3) do
        mounts := mounts ++ [⟨w, ← pick ["a", "b", "c"], ← chance 60⟩]
    if mounts.isEmpty then continue
    let text (m : Mounts.Mount) := s!"{m.workload}:{m.volume}:{if m.readOnly then "ro" else "rw"}"
    out := out ++ [s!"{list text mounts} = {Mounts.valid mounts}"]
  return "\n".intercalate out ++ "\n"

/-- Who asks for which volume: `me`, among others of the project and of another one. -/
def holderCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 150 do
    let mut insts : List (String × Mounts.Inst) := []
    for who in ["me", "here", "here", "here", "elsewhere"] do
      let mut volumes : List String := []
      for v in ["a", "b", "c"] do
        if ← chance 35 then volumes := volumes ++ [v]
      let state ← below 3
      insts := insts ++ [(who, ⟨volumes, state != 0, state == 1⟩)]
    let others := (insts.filter (·.1 == "here")).map (·.2)
    let answer := match Mounts.ask others "a" with
      | .free => "free" | .wait => "wait" | .taken => "taken"
    let text (i : String × Mounts.Inst) :=
      let state := if !i.2.live then "finished" else if i.2.stopping then "stopping" else "up"
      s!"{i.1}:{state}:{commas i.2.volumes}"
    out := out ++ [s!"a {list text insts} = {answer}"]
  return "\n".intercalate out ++ "\n"

/-- The limit, how much of the end is read, what is written (`restart`: by a daemon that
finds the files there), and what is in both files and read then. -/
def logCases : Gen String := do
  let mut out : List String := []
  let letters := "abcdefghijklmnopqrstuvwxyz".toList
  for _ in List.range 120 do
    let max := 1 + (← below 9)
    let n ← below 12
    let mut l : Logs.Log Char := ⟨[], []⟩
    let mut said : List String := []
    let mut next := 0
    for _ in List.range (1 + (← below 6)) do
      if ← chance 15 then
        said := said ++ ["restart"]
        continue
      let length ← below 14
      let data := (List.range length).map fun i => letters[(next + i) % 26]!
      next := next + length
      l := Logs.write max l data
      said := said ++ [if data.isEmpty then "-" else chars data]
    let text (d : List Char) := if d.isEmpty then "-" else chars d
    out := out ++ [s!"{max} {n} {",".intercalate said} {text l.now} {text l.before} {text (Logs.tail n l)}"]
  return "\n".intercalate out ++ "\n"

def repoNameCases : Gen String := do
  let long (n : Nat) := String.ofList (List.replicate n 'a')
  let fixed := ["", "a", "a/b", "/a", "a/", "a//b", "..", "a/../b", "a/_manifests", "a/_layers/sha256",
    ".partial", "a.b", "a..b", "a_b", "a__b", "a___b", "a--b", "a-.b", "a._b", "-a", "a-", "Ab",
    long 128, long 129, long 255, long 256, long 127 ++ "/" ++ long 127, long 127 ++ "/" ++ long 128]
  let random ← times 200 do
    return String.ofList (← times (1 + (← below 7)) (pick "aab19zZ__..--/:é".toList))
  return String.join ((fixed ++ random).map fun n =>
    s!"{n} = {RepoNames.repository n.toList} {RepoNames.tag n.toList}\n")

/-! ## Endings, disks, tokens, and what is served -/

/-- All there are: whether the guest crashed, ended by itself, was to stop, and ran out of
time, and the exit code it gave. -/
def endingCases : String :=
  let both := [false, true]
  String.join <| both.flatMap fun a => both.flatMap fun b => both.flatMap fun c =>
    both.flatMap fun d => ([none, some 0, some 1, some 137] : List (Option Int)).map fun code =>
      let (state, run) := Endings.verdict (Endings.container a b c d code)
      let state := match state with | .exited => "Exited" | .failed => "Failed"
      let run := match run with
        | .succeeded => "Succeeded" | .failed => "Failed"
        | .timedOut => "TimedOut" | .cancelled => "Cancelled"
      s!"{a} {b} {c} {d} {opt toString code} = {state} {run}\n"

/-- What the disk names, the workload's image, and whether it is accepted. `@` is where the
images are. -/
def diskCases : Gen String := do
  let parts (s : String) : Disks.Path := Disks.path (s.splitOn "/")
  let files := ["@/vm/a.img", "@/vm/b.img", "@/local.img", "@/secret"].map parts
  let sources := ["https://new", "@/local.img", "@/vm/b.img", "@/./local.img"]
  let mut out : List String := []
  for _ in List.range 200 do
    let mut named := "@"
    for _ in List.range (← below 3) do
      named := named ++ (← pick ["/", "/.", "/..", "/vm", "/vm"])
    -- Out of the directory that `@` is, there is nothing known.
    if (Disks.follow (parts named)).length = 0 then named := "@/vm"
    named := named ++ (← pick ["/a.img", "/b.img", "/local.img", "/secret", "/gone.img", "/vm", ""])
    let source ← pick sources
    let from' := if source.startsWith "@" then some (parts source) else none
    let ok := (Disks.base files (parts "@/vm") from' (parts named)).isSome
    out := out ++ [s!"{named} {source} = {ok}"]
  return "\n".intercalate out ++ "\n"

/-- A secret, the tokens there are, with theirs and when they expire, and whose it is, at 5. -/
def tokenCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 60 do
    let mut l : List Tokens.Token := []
    for (n, s) in [("ci", "s1"), ("dev", "s2"), ("old", "s3")] do
      if ← chance 70 then l := l ++ [⟨n, s, ← sometimes 60 (return ← pick [3, 4, 6, 7])⟩]
    let secret ← pick ["s1", "s2", "s3", "s4", "ci"]
    let text (t : Tokens.Token) := s!"{t.name}:{t.secret}:{opt toString t.expires}"
    let got := (Tokens.authenticate l 5 secret).map (·.name)
    out := out ++ [s!"{secret} {if l.isEmpty then "none" else list text l} = {got.getD "none"}"]
  return "\n".intercalate out ++ "\n"

def serveCases : Gen String := do
  let mut out : List String := []
  let ports := [none, some 1, some 2, some 3]
  for r in ports do for w in ports do for s in ports do
    let l := Serve.mounts r w s
    let asked := [(1, false), (1, true), (2, false), (2, true), (3, false)].map fun (p, v2) =>
      match Serve.ask l p v2 with
      | some .registry => "registry" | some .console => "console" | some .s3 => "s3" | none => "none"
    let p := opt (toString (α := Nat))
    out := out ++ [s!"node {p r} {p w} {p s} = {" ".intercalate asked}"]
  let mode : Serve.Mode → String | .https => "https" | .http => "http" | .tcp => "tcp"
  for _ in List.range 80 do
    let mut l : List Serve.Service := []
    for n in ["a", "b", "c"] do
      if ← chance 70 then
        let mut endpoints : List Serve.Endpoint := []
        for p in [80, 443] do
          if ← chance 70 then
            endpoints := endpoints ++ [⟨← pick' [return .https, return .http, return .tcp], p, ← pick [80, 8080]⟩]
        l := l ++ [⟨n, (← pick ["p", "q"], s!"w{n}"), endpoints⟩]
    if l.isEmpty then continue
    let text (s : Serve.Service) := s!"{s.name}@{s.owner.1}/{s.owner.2}[" ++
      commas (s.endpoints.map fun e => s!"{mode e.mode}:{e.port}:{e.target}") ++ "]"
    let answers := ["a", "b", "c"].flatMap fun n => [80, 443].map fun p =>
      match Serve.served l n p with
      | some (m, o, t) => s!"{mode m}:{o.1}/{o.2}:{t}"
      | none => "none"
    out := out ++ [s!"services {list text l} = {" ".intercalate answers}"]
  return "\n".intercalate out ++ "\n"

/-! ## Applying manifests -/

/-- Lines of what there is, what is applied, and what that does: the plan, and then
what there is, what went to the trash, and which workloads' instances are disowned. -/
def applyCases : Gen String := do
  let mut out : List String := []
  let names := ["a", "b"]
  let secrets := ["a-url", "a-password", "b-url", "b-password", "key"]
  let keys : List Apply.Key := names.map (.workload, ·) ++ names.map (.volume, ·) ++
    secrets.map (.secret, ·)
  let kindText : Apply.Kind → String
    | .workload => "workload" | .volume => "volume" | .secret => "secret"
  let keyText (k : Apply.Key) := s!"{kindText k.1}/{k.2}"
  let table {β : Type} (l : List (String × Option β)) (n : String) : Option β := (l.lookup n).join
  let each {α β : Type} (ks : List α) (g : α → Gen β) : Gen (List (α × β)) :=
    ks.mapM fun k => return (k, ← g k)
  let maybe (percent : Nat) : Gen (Option Nat) := do
    if ← chance percent then return some (← pick [1, 2]) else return none
  for k in List.range 400 do
    let dbs ← each names fun _ => maybe 40
    let made (k : Apply.Key) := (Apply.maker k).bind (table dbs)
    let owned ← each keys fun k => do
      match made k with
      -- The values of a database's secrets are its own.
      | some d => return some (⟨if k.1 = .secret then 100 else d, true⟩ : Apply.Rec)
      | none => return (← maybe 50).map (⟨·, false⟩)
    let old : Apply.Project := ⟨fun k => (owned.lookup k).join, table (← each names fun _ => maybe 50),
      table dbs, [], []⟩
    let wantedDbs ← each names fun _ => maybe 40
    let wanted ← each keys fun k => do
      -- Mostly none that are in the way.
      let clash := ((Apply.maker k).bind (table wantedDbs)).isSome
      if ← chance (if clash then 3 else 40) then
        if k.1 = .secret then return some (← pick [none, some 1, some 2, some 100])
        else return some (some (← pick [1, 2]))
      else return none
    let m : Apply.Manifest := ⟨fun k => (wanted.lookup k).join, table (← each names fun _ => maybe 50),
      table wantedDbs, ← chance 60⟩
    let new := Apply.desired old m names
    let action : Apply.Action → String
      | .create => "create" | .update => "update" | .delete => "delete"
    let recText (k : Apply.Key) (r : Apply.Rec) :=
      s!"{keyText k}={if r.made then "made" else toString r.spec}"
    let projectText (p : Apply.Project) := commas <|
      keys.filterMap (fun k => (p.owned k).map (recText k)) ++
      names.filterMap (fun n => (p.buckets n).map (s!"bucket/{n}={·}")) ++
      names.filterMap (fun n => (p.databases n).map (s!"database/{n}={·}"))
    out := out ++ [s!"case {k}", projectText old,
      s!"{if m.prune then "prune" else "keep"} " ++ commas (
        keys.filterMap (fun k => (m.owned k).map fun v => s!"{keyText k}={opt toString v}") ++
        names.filterMap (fun n => (m.buckets n).map (s!"bucket/{n}={·}")) ++
        names.filterMap (fun n => (m.databases n).map (s!"database/{n}={·}")))]
    if keys.any fun k => (Apply.after old m k).isNone then
      out := out ++ ["refused"]
    else
      let plan := keys.filterMap (fun k => (Apply.plan old m k).map fun a => (keyText k, a)) ++
        names.filterMap (fun n =>
          (Apply.planned (old.buckets n) (m.buckets n) m.prune).map (s!"bucket/{n}", ·)) ++
        names.filterMap (fun n =>
          (Apply.planned (old.databases n) (m.databases n) m.prune).map (s!"database/{n}", ·))
      let trash := new.trash.map fun
        | .volume n s => s!"volume/{n}={if (old.owned (.volume, n)).any (·.made) then "made" else toString s}"
        | .bucket n s => s!"bucket/{n}={s}"
      let disowned := names.filter fun n =>
        let was := old.owned (.workload, n)
        was.isSome && !Apply.continues was (new.owned (.workload, n))
      out := out ++ [commas (plan.map fun (k, a) => s!"{k}={action a}"), projectText new,
        s!"{commas trash} {commas disowned}"]
  return "\n".intercalate out ++ "\n"

/-! ## In the guest -/

def orNone (l : List String) : String := if l.isEmpty then "none" else commas l

/-- Links in the image, the volumes' paths, and which goes where, in which order. -/
def mountpointCases : Gen String := do
  let links := ["var/run>/run", "l>data/x", "loop>/loop", "srv/up>../data", "srv/abs>/srv/up/y",
    "out>../../etc", "self>."]
  let paths := ["/var/run/a", "/run/a", "/run", "/data", "/data/x", "/data/x/y", "/l", "/l/z",
    "/loop/a", "/srv/up", "/srv/abs", "/srv/up/../w", "/out", "/etc", "/self/data", "//data/./q",
    "/database", "/srv", "/self"]
  let mut out : List String := []
  for _ in List.range 300 do
    let there ← links.filterM fun _ => chance 60
    let mut mounts : List String := []
    for _ in List.range (1 + (← below 3)) do mounts := mounts ++ [← pick paths]
    let table : List (Mountpoints.Path × (Bool × List String)) := there.map fun l => match l.splitOn ">" with
      | [a, b] => (a.splitOn "/", (b.startsWith "/", b.splitOn "/"))
      | _ => ([], (false, []))
    let got : Option (List (Nat × Mountpoints.Path)) := Mountpoints.places (fun p => table.lookup p) (mounts.map (·.splitOn "/"))
    let text := match got with
      | none => "refused"
      | some l => commas (l.map fun (m : Nat × Mountpoints.Path) => s!"{m.1}:{"/".intercalate m.2}")
    out := out ++ [s!"{orNone there} {commas mounts} = {text}"]
  return "\n".intercalate out ++ "\n"

/-- What the image says, its users and groups, and who that is. -/
def userCases : Gen String := do
  let mut out : List String := []
  let names := ["app", "www", "root", "nobody"]
  for _ in List.range 200 do
    let mut users : List Guest.User := []
    for _ in List.range (← below 4) do
      users := users ++ [⟨← pick names, ← pick [0, 7, 1000], ← pick [0, 7, 50]⟩]
    let mut groups : List (String × Nat) := []
    for _ in List.range (← below 3) do groups := groups ++ [(← pick names, ← pick [0, 7, 50])]
    let who : Gen Guest.Id := do
      if ← chance 50 then return .num (← pick [0, 7, 1000, 1001]) else return .name (← pick names)
    let user ← who
    let group ← if ← chance 50 then pure none else some <$> who
    let text : Guest.Id → String | .num n => toString n | .name s => s
    let spec := text user ++ (match group with | none => "" | some g => ":" ++ text g)
    let passwd := users.map fun u => s!"{u.name}:x:{u.uid}:{u.gid}::/:/bin/sh"
    let answer := match Guest.find users groups user group with
      | none => "unknown" | some (u, g) => s!"{u}:{g}"
    out := out ++ [s!"{spec} {orNone passwd} {orNone (groups.map fun (n, g) => s!"{n}:x:{g}:")} = {answer}"]
  return "\n".intercalate out ++ "\n"

/-- All orders in which a workload starts and is told to stop, and when its process is. -/
def stopCases : String :=
  let stops (n : Nat) := List.replicate n Guest.Event.stop
  String.join <| (List.range 4).flatMap fun a => (List.range 3).map fun b =>
    let l := stops a ++ [Guest.Event.started] ++ stops b
    let text : Guest.Event → String | .started => "started" | .stop => "stop"
    s!"{commas (l.map text)} = {commas ((Guest.told .starting l).map toString)}\n"

/-- What each module depends on (only on ones named before it), which are wanted, and the
order. -/
def moduleCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 100 do
    let mut deps : List (String × List String) := []
    for m in ["a", "b", "c", "d", "e", "f"] do
      let on ← (deps.map (·.1)).filterM fun _ => chance 35
      deps := deps ++ [(m, if ← chance 50 then on else on.reverse)]
    let mut wanted : List String := []
    for _ in List.range (1 + (← below 4)) do wanted := wanted ++ [← pick (deps.map (·.1))]
    let order := Modules.order (fun m => (deps.lookup m).getD []) 7 wanted
    let all ← if ← chance 50 then pure deps else pure deps.reverse
    out := out ++ [s!"{commas (all.map fun (m, d) => s!"{m}>{"+".intercalate d}")} {commas wanted} = {commas order}"]
  return "\n".intercalate out ++ "\n"

/-! ## Around the daemon -/

/-- Writing to a log, and reading it in between. -/
def followCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 200 do
    let max := 1 + (← below 6)
    let mut files : Follow.Files Char := []
    let mut at' : Option Follow.At := none
    let mut steps : List String := []
    let mut c := 0
    for _ in List.range (2 + (← below 12)) do
      if ← chance 55 then
        let n := 1 + (← below (2 * max))
        let data := (List.range n).map fun i => Char.ofNat (97 + (c + i) % 26)
        c := c + n
        files := data.foldl (Follow.put max) files
        steps := steps ++ [s!"write:{String.ofList data}"]
      else
        let a := at'.getD (Follow.start files)
        let (got, a) := Follow.read files (files.length + 1) a
        if !files.isEmpty then at' := some a
        steps := steps ++ [s!"read:{String.ofList got}"]
    out := out ++ [s!"{max} {commas steps}"]
  return "\n".intercalate out ++ "\n"

/-- Flows that are opened and closed, and the port that the source's next one asks for. -/
def flowPortCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 150 do
    let mut s := Flows.State.empty
    let mut steps : List String := []
    for _ in List.range (3 + (← below 12)) do
      let (what, src, port) ← if s.flows.isEmpty || (← chance 55) then
          let src := 1 + (← below 2)
          let port ← match s.wanted src with
            | some p => if ← chance 75 then pure p else pure (100 + (← below 3))
            | none => pure (100 + (← below 3))
          pure ("open", src, port)
        else
          let f ← pick s.flows
          pure ("close", f.1, f.2)
      s := if what == "open" then s.opened src port else s.closed src port
      steps := steps ++ [s!"{what}:{src}:{port}={(s.wanted src).getD 0}"]
    out := out ++ [" ".intercalate steps]
  return "\n".intercalate out ++ "\n"

def kindText : Requests.Kind → String
  | .volume => "volume" | .bucket => "bucket" | .secret => "secret" | .workload => "workload"

/-- Requests to a project that has the database `d`, whether each is done, and what there is
then. -/
def changeCases : Gen String := do
  let made (k : Requests.Kind) (n : String) (spec : Requests.Spec := Requests.nothing) : Requests.Thing :=
    ⟨k, n, true, spec⟩
  let first : Requests.Project := ⟨[made .volume "d", made .secret "d-password", made .secret "d-url",
    made .workload "d" ⟨["d"], ["d-password"]⟩], [], []⟩
  let name : Requests.Kind → Gen String
    | .secret => do pick ["a", "b", "b", "d-url", "d-password"]
    | _ => do pick ["a", "a", "b", "b", "d"]
  let specText (s : Requests.Spec) := s!"{"+".intercalate s.mounts}/{"+".intercalate s.secrets}"
  let mut out : List String := []
  for _ in List.range 250 do
    let mut p := first
    let mut steps : List String := []
    for _ in List.range (8 + (← below 20)) do
      -- Most are to be done, not refused.
      let ask : Gen (Requests.Request × String) := do
        let k ← pick [Requests.Kind.volume, .bucket, .secret, .workload, .workload]
        let n ← name k
        let spec ← if k = .workload then do
            let mounts ← if ← chance 50 then pure [] else times (1 + (← below 2)) (name .volume)
            let secrets ← if ← chance 50 then pure [] else times 1 (name .secret)
            pure (⟨mounts, secrets⟩ : Requests.Spec)
          else pure Requests.nothing
        let t : Requests.Thing := ⟨k, n, false, spec⟩
        let (r, text) ← match ← below 12 with
          | 0 | 1 | 10 | 11 => do
            let rules ← upTo 2 (do
              let dk ← pick [Requests.Kind.workload, .bucket]
              pure (⟨← name .workload, dk, ← name dk⟩ : Requests.Rule))
            pure (Requests.Request.policy rules, "policy:" ++
              "+".intercalate (rules.map fun (r : Requests.Rule) => s!"{r.src}>{kindText r.kind}>{r.dst}"))
          | 2 | 3 | 4 => pure (Requests.Request.delete k n, s!"delete:{kindText k}:{n}")
          | 5 => pure (Requests.Request.update t, s!"update:{kindText k}:{n}:{specText spec}")
          | _ => pure (if k = .secret then
              (Requests.Request.update t, s!"update:{kindText k}:{n}:{specText spec}")
            else (Requests.Request.create t, s!"create:{kindText k}:{n}:{specText spec}"))
        return (r, text)
      let mut (r, text) ← ask
      for _ in List.range (← pick [0, 6, 6]) do
        if (Requests.handle p r).isNone then (r, text) ← ask
      let (done, q) := match Requests.handle p r with
        | some q => ("done", q)
        | none => ("refused", p)
      p := q
      steps := steps ++ [s!"{text}={done}"]
    let things := p.things.map fun (t : Requests.Thing) =>
      s!"{kindText t.kind}:{t.name}" ++ if t.kind = .workload then s!":{specText t.spec}" else ""
    let trash := p.trash.map fun (k, n) => s!"{kindText k}:{n}"
    out := out ++ [s!"{" ".intercalate steps} | {commas things} | {orNone trash}"]
  return "\n".intercalate out ++ "\n"

/-- The parameters that a browser comes back with, and what they are taken for. -/
def callbackCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 300 do
    let mut query : List (String × String) := []
    if ← chance 90 then query := query ++ [("state", ← pick ["mine", "mine", "mine", "other", ""])]
    if ← chance 90 then query := query ++ [("iss", ← pick ["https://us", "https://us", "https://us", "https://evil"])]
    if ← chance 70 then query := query ++ [("code", ← pick ["c", "a b&state=mine", ""])]
    if ← chance 20 then query := query ++ [("state", ← pick ["mine", "other"])]
    if ← chance 20 then query := query ++ [("error", "access_denied")]
    if ← chance 40 then query := query.reverse
    let path ← pick ["/callback", "/callback", "/callback", "/callback", "/favicon.ico", "/callback/"]
    let answer := match Client.callback "mine" "https://us" path query with
      | none => "nothing" | some .refused => "refused" | some (.code c) => s!"code:{c}"
    out := out ++ [s!"{path};{commas (query.map fun (k, v) => s!"{k}={v}")};{answer}"]
  return "\n".intercalate out ++ "\n"

/-- `config.toml`, what is changed in it, and what it is then. -/
def settingCases : Gen String := do
  let keys : List Client.Key := [(none, "a"), (none, "b"), (some "t", "a"), (some "t", "b"), (some "u", "a"),
    (some "tools", "x")]
  let text (k : Client.Key) := match k with | (none, n) => n | (some t, n) => s!"{t}.{n}"
  let entries (l : List (Client.Key × Option String)) :=
    orNone (l.map fun (k, v) => s!"{text k}={v.getD "null"}")
  let mut out : List String := []
  for _ in List.range 200 do
    let old ← keys.filterM fun _ => chance 50
    let old ← old.mapM fun k => do pure (k, some (toString (← below 3)))
    let changed ← (keys.take 5).filterM fun _ => chance 40
    let changed := changed ++ (if ← chance 15 then [(some "tools", "x")] else []) ++
      (if ← chance 10 then [(none, "tools")] else [])
    let changes ← changed.mapM fun k => do
      let v ← below 3
      pure (k, if ← chance 30 then none else some (toString (3 + v)))
    let file : Client.File := fun k => (old.lookup k).join
    let result := match Client.edit file changes with
      | none => "refused"
      | some g => entries (keys.filterMap fun k => (g k).map fun v => (k, some v))
    out := out ++ [s!"{entries old} {entries changes} {result}"]
  return "\n".intercalate out ++ "\n"

/-- The file that is there, what a download gives, what is used, and what is there then. -/
def downloadCases : String :=
  let all := [none, some "right", some "wrong"]
  let digest (c : String) := if c = "right" then 1 else 2
  String.join <| all.flatMap fun there => all.map fun download =>
    let (used, after) := Client.pinned digest 1 there download
    s!"{opt id there} {opt id download} {opt id used} {opt id after}\n"

/-- Names and addresses, and what a file says with them replaced. `_` is a space, `;` the end
of a line. -/
def replaceCases : Gen String := do
  let words := ["api-a", "api-b", "10.0.0.2", "10.0.0.20", "api-a.local", "localhost", ""]
  let mut out : List String := []
  for _ in List.range 150 do
    let changes ← upTo 3 (do pure (← pick (words.take 4), ← pick (words.take 4)))
    let text ← times (1 + (← below 6)) (do pure (← pick words, ← pick ["_", ";"]))
    let last ← pick (words.take 4)
    let text := text ++ (if ← chance 30 then [(last, "")] else [])
    let show' (l : List (String × String)) := String.join (l.map fun (w, s) => w ++ s)
    out := out ++ [s!"{orNone (changes.map fun (a, b) => s!"{a}>{b}")} {show' text} {show' (Client.replace changes text)}"]
  return "\n".intercalate out ++ "\n"

/-- What an image is called, random letters, and the workload's name. -/
def generatedCases : Gen String := do
  let parts := ["alpine", "9lives", "My_App", "-", "--x", "a.b", "é", "x-", "node", "0", "Z",
    "averyveryverylongnameforanimagethatisntcut"]
  let mut out : List String := []
  for _ in List.range 200 do
    let base := String.join (← times (1 + (← below 3)) (pick parts))
    let registry ← pick ["", "", "ghcr.io/x/", "localhost:5000/"]
    let tag ← pick ["", ":1.2", "@sha256:abc", ":v1@sha256:abc"]
    let suffix ← times 5 (pick "abcdefghijklmnop".toList)
    out := out ++ [s!"{registry}{base}{tag} {String.ofList suffix} {String.ofList (Client.named base.toList suffix)}"]
  return "\n".intercalate out ++ "\n"

/-- Job runs and backups that a daemon left, and how the next one finds them. -/
def startupCases : Gen String := do
  let word : Startup.Status → String
    | .running => "running" | .succeeded => "succeeded" | .failed => "failed"
    | .skipped => "skipped"
  let mut out : List String := []
  for _ in List.range 40 do
    let all ← times (← below 7) do
      let run ← pick [true, false]
      let status ← pick ([.running, .running, .succeeded, .failed] ++ if run then [.skipped] else [])
      return (run, status)
    let show' := fun (f : Startup.Status → Startup.Status) =>
      if all.isEmpty then "none" else " ".intercalate <| all.map fun (run, s) =>
        s!"{if run then "run" else "backup"}:{word (f s)}"
    out := out ++ [s!"{show' id} -> {show' Startup.settle}"]
  return "\n".intercalate out ++ "\n"

/-- Lines of what happens to a workload, when, and then how many connections are open, and
whether it sleeps (`z`). -/
def sleepCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 150 do
    let mut u : Sleep.Use := {}
    let mut now := 0
    let mut gen := 1
    let mut line : List String := []
    for _ in List.range 25 do
      now := now + (← pick [0, 1, 1, 2, 3, 5])
      if ← chance 4 then gen := gen + 1
      let idle ← pick [some 4, some 4, some 4, some 4, some 4, some 4, some 8, none]
      let s : Sleep.Step ← pick <| [.pass gen idle true, .pass gen idle true, .pass gen idle true,
        .pass gen idle (← chance 60)] ++ (if ← chance 40 then [.opened] else []) ++
        (if ← chance 15 then [.wake] else []) ++ if u.opened ≠ 0 then [.closed, .closed] else []
      u := u.step now s
      let text := match s with
        | .opened => s!"open:{now}" | .closed => s!"close:{now}" | .wake => s!"wake:{now}"
        | .pass g idle up => s!"pass:{now}:{g}:{opt toString idle}:{if up then "up" else "down"}"
      line := line ++ [s!"{text}={u.opened}{if u.asleep then "z" else ""}"]
    out := out ++ [" ".intercalate line]
  return "\n".intercalate out ++ "\n"

/-- How many instances a workload has as each connection comes, and which gets it. -/
def turnCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 60 do
    let mut next := 0
    let mut line : List String := []
    let mut n ← below 5
    for _ in List.range 15 do
      if ← chance 20 then n ← below 5
      let (t, k) := turn (List.range n) next
      next := k
      line := line ++ [s!"{n}:{match t with | some t => toString t | none => "-"}"]
    out := out ++ [" ".intercalate line]
  return "\n".intercalate out ++ "\n"

/-- What is in a project, and what keeps it from being deleted. -/
def leftCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 120 do
    let items ← times (← below 7) do
      let k ← pick Kind.all
      let part ← if k = .workload ∨ k = .volume ∨ k = .secret then chance 60 else pure false
      return (k, part)
    let word : Item → String := fun (k, part) =>
      (k.word.replace " " "-") ++ if part then "+" else ""
    let l := (left items).map fun (n, k) => s!"{n} {k.word}{if n = 1 then "" else "s"}"
    out := out ++ [s!"{if items.isEmpty then "none" else " ".intercalate (items.map word)}: {", ".intercalate l}"]
  return "\n".intercalate out ++ "\n"

open Edges in
/-- What the kernel might send about held packets, some of it broken, and what is read. -/
def heldCases : Gen String := do
  let hex : Bytes → String := fun b => String.join <| b.map fun n =>
    String.ofList [Nat.digitChar (n / 16), Nat.digitChar (n % 16)]
  let mut out : List String := []
  for _ in List.range 250 do
    let bytes : Nat → Gen Bytes := fun n => do times (← below n) (below 256)
    let parts ← times (1 + (← below 3)) do
      let p : Held := ⟨(← pick [0, 7, 65536, 4294967295]), ← bytes 9⟩
      let m := message p (← bytes 5) (← bytes 20)
      match ← below 11 with
      -- Too short, or not a multiple of four.
      | 5 => return (le4 (← pick [0, 4, 16, 19, 20])) ++ m.drop 4
      | 6 | 7 => return (le4 (m.length - 1 - (← below 3))) ++ m.drop 4
      | 0 => return m.take (← below m.length)
      | 1 => do let i ← below m.length; return m.set i (← pick [0, 1, 3, 4, 10, 255])
      | 2 => return m.set 4 (← pick [1, 2, 3])
      | 3 => do let i ← below 6; return m.set (20 + i) (← pick [0, 1, 3, 4, 5, 200])
      | _ => return m
    let data := parts.flatten
    let held := (heldIn (data.length + 1) data).map fun h => s!"{h.id}:{hex h.head}"
    out := out ++ [s!"{hex data} {if held.isEmpty then "none" else ",".intercalate held}"]
  return "\n".intercalate out ++ "\n"

open Edges in
/-- Headers, the body, and what becomes of a request. -/
def revisionCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 400 do
    let good ← chance 70
    let version ← pick (some Edges.current :: if good then [] else
      [none, some "2025-06-18", some "2024-11-05", some "1999-01-01"])
    let method ← pick ["tools/call", "tools/list", "ping"]
    let name ← pick [some "logs", some "exec", none]
    let off : Option String → List (Option String) → Gen (Option String) := fun v other => do
      if ← chance 12 then pick other else return v
    let b : Body := ⟨← off version [none, some "2025-06-18"], method, name⟩
    let h : Headers := ⟨version, ← off (some method) [none, some "ping", some "tools/list"],
      ← off name [none, some "logs", some "exec"]⟩
    let word := match isCurrent h b with
      | .current => "current" | .earlier => "earlier"
      | .mismatch => "mismatch" | .unsupported => "unsupported"
    let o := fun (v : Option String) => v.getD "-"
    out := out ++ [s!"{o h.version} {o h.method} {o h.name} {o b.version} {b.method} {o b.name} {word}"]
  return "\n".intercalate out ++ "\n"

open Edges in
/-- An address as it is typed, and as it is used. -/
def addressCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 200 do
    let typed ← pick ["https", "https", "http", "ftp", ""]
    let u : Url := {
      scheme := if typed = "" then "https" else typed
      host := ← pick ["ownlab.tail1.ts.net", "localhost", "127.0.0.1", "[::1]", "127.0.0.2",
        "localhost.example.com", "[::2]"]
      port := ← pick [none, none, some 80, some 443, some 8443]
      user := ← chance 15 }
    let user ← if u.user then pick ["me@", "me:pw@", ":pw@"] else pure ""
    let port := match u.port with | some p => s!":{p}" | none => ""
    let rest ← pick ["", "/", "/p/x?y=https://z", "/#a"]
    let scheme := if typed = "" then "" else typed ++ "://"
    out := out ++ [s!"{scheme}{user}{u.host}{port}{rest} {(normalize u).getD "refused"}"]
  return "\n".intercalate out ++ "\n"

/-- Each field of a spec, and whether instances go on as they are if it changes. -/
def runtimeCases : Gen String := do
  let lines : String → List (String × Bool) → List String := fun kind fields =>
    fields.map fun (f, live) => s!"{kind} {f} {if live then "same" else "new"}"
  return "\n".intercalate
    (lines "workload" Edges.workloadFields ++ lines "database" Edges.databaseFields) ++ "\n"

def durationCases : Gen String := do
  let mut out : List String := ["0 0s"]
  for _ in List.range 150 do
    let n := (← below 4) * 86400 + (← below 24) * 3600 * (← below 2) + (← below 60) * 60 * (← below 2) +
      (← below 60) * (← below 2)
    out := out ++ [s!"{n} {Edges.duration n}"]
  return "\n".intercalate out ++ "\n"

open Edges in
/-- Secrets and workloads before and after, and what is said of them. -/
def reportCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 200 do
    let mut line : List String := []
    for n in List.range 4 do
      if ← chance 50 then
        let value : Gen (Option Nat) := pick [none, some 1, some 2]
        let (a, b) := (← value, ← value)
        let o := fun (v : Option Nat) => match v with | some n => toString n | none => "-"
        line := line ++ [s!"secret:x{n}:{o a}:{o b}:{(said a b).getD "-"}"]
      else
        let value : Gen (Option Workload) := do
          if ← chance 20 then return none
          return some ⟨← chance 30, 1 + (← below 2), ← below 2⟩
        let (a, b) := (← value, ← value)
        let o := fun (v : Option Workload) => match v with
          | some w => s!"{if w.stopped then 1 else 0}{w.generation}{w.spec}" | none => "-"
        line := line ++ [s!"workload:x{n}:{o a}:{o b}:{(saidOfWorkload a b).getD "-"}"]
    out := out ++ [" ".intercalate line]
  return "\n".intercalate out ++ "\n"

/-- What is in the trash, what is asked for, and what that is. -/
def matchingCases : Gen String := do
  let mut out : List String := []
  for _ in List.range 150 do
    let n ← below 6
    let entries ← (List.range n).mapM fun i => do
      return (⟨s!"t{i}", ← pick ["a", "b", "ab", "t0", "t1"]⟩ : Edges.Entry)
    let key ← pick ["a", "b", "t0", "t1", "t2", "c"]
    let show' := fun (l : List Edges.Entry) =>
      if l.isEmpty then "none" else ",".intercalate (l.map fun e => s!"{e.id}:{e.name}")
    out := out ++ [s!"{show' entries} {key} {show' (Edges.matching entries key)}"]
  return "\n".intercalate out ++ "\n"

def main : IO Unit := do
  let write (path what : String) (seed : UInt64) (g : Gen String) : IO Unit := do
    let dir := s!"../crates/{path}/testdata"
    IO.FS.createDirAll dir
    IO.FS.writeFile s!"{dir}/{what}.txt" (header s!"Test vectors: {what}" ++ (g.run' seed).run)
  let cases (n : Nat) (g : Nat → Gen String) : Gen String :=
    return String.join (← (List.range n).mapM g)
  write "ownlab-net" "firewall" 1 (cases 40 firewallCase)
  write "ownlab-net" "net" 2 netCases
  write "ownlab-net" "learned" 10 learnedCases
  write "ownlab-net" "limiter" 3 limiterCases
  write "ownlab-net" "dns" 12 dnsCases
  write "ownlab-net" "flow" 13 flowCases
  write "ownlab-nft" "ranges" 4 rangesCases
  write "ownlab-api" "policy" 5 (cases 60 policyCase)
  write "ownlab-api" "policy-text" 14 policyTextCases
  write "ownlab-api" "size" 6 sizeCases
  write "ownlab-api" "name" 7 nameCases
  write "ownlab-daemon" "network" 9 (cases 80 networkCase)
  write "ownlab-daemon" "grants" 11 grantsCases
  write "ownlab-s3" "canonical" 15 canonicalCases
  write "ownlab-s3" "chunked" 16 chunkedCases
  write "ownlab-s3" "buckets" 17 bucketCases
  write "ownlab-s3" "listing" 18 listingCases
  write "ownlab-s3" "ranges" 19 rangeCases
  write "ownlab-daemon" "published" 20 publishedCases
  write "ownlab-s3" "storage" 21 storageCases
  write "ownlab-daemon" "scopes" 22 scopeCases
  write "ownlab-daemon" "requests" 23 requestCases
  write "ownlab-daemon" "sign_in" 24 signInCases
  write "ownlab-daemon" "names" 25 answerCases
  write "ownlab-net" "uplink" 26 uplinkCases
  write "ownlab-daemon" "trash" 27 trashCases
  write "ownlab-daemon" "reconcile" 28 reconcileCases
  write "ownlab-daemon" "jobs" 29 jobCases
  write "ownlab-daemon" "upkeep" 30 upkeepCases
  write "ownlab-daemon" "metadata" 31 metadataCases
  write "ownlab-imds" "sessions" 32 sessionCases
  write "ownlab-image" "layers" 33 layerCases
  write "ownlab-registry" "registry" 34 registryCases
  write "ownlab-daemon" "clients" 35 clientCases
  write "ownlab-api" "frames" 36 frameCases
  write "ownlab-daemon" "snapshots" 37 snapshotCases
  write "ownlab-vmm" "configs" 38 vmmCases
  write "ownlab-daemon" "tailnet" 39 tailnetCases
  write "ownlab-daemon" "apply" 40 applyCases
  write "ownlab-image" "images" 41 imageCases
  write "ownlab-daemon" "cloudinit" 42 cloudInitCases
  write "ownlab-daemon" "store" 43 storeCases
  write "ownlab-client" "renewal" 44 renewalCases
  write "ownlab-api" "mounts" 45 mountCases
  write "ownlab-daemon" "holders" 46 holderCases
  write "ownlab-daemon" "logs" 47 logCases
  write "ownlab-registry" "names" 48 repoNameCases
  write "ownlab-daemon" "endings" 49 (return endingCases)
  write "ownlab-image" "disks" 50 diskCases
  write "ownlab-daemon" "tokens" 51 tokenCases
  write "ownlab-daemon" "serve" 52 serveCases
  write "ownlab-daemon" "listeners" 53 listenerCases
  write "ownlab-daemon" "resizes" 54 resizeCases
  write "ownlab-guest" "mountpoints" 55 mountpointCases
  write "ownlab-guest" "users" 56 userCases
  write "ownlab-guest" "stops" 57 (return stopCases)
  write "ownlab-image" "modules" 58 moduleCases
  write "ownlab-daemon" "follow" 59 followCases
  write "ownlab-net" "flows" 60 flowPortCases
  write "ownlab-daemon" "changes" 61 changeCases
  write "ownlab-client" "callbacks" 62 callbackCases
  write "ownlab-daemon" "settings" 63 settingCases
  write "ownlab-image" "downloads" 64 (return downloadCases)
  write "ownlab-guest" "words" 65 replaceCases
  write "ownlab-cli" "generated" 66 generatedCases
  write "ownlab-daemon" "startup" 67 startupCases
  write "ownlab-daemon" "turns" 68 turnCases
  write "ownlab-daemon" "left" 69 leftCases
  write "ownlab-nft" "held" 70 heldCases
  write "ownlab-daemon" "revisions" 71 revisionCases
  write "ownlab-client" "addresses" 72 addressCases
  write "ownlab-api" "runtime" 73 runtimeCases
  write "ownlab-api" "durations" 74 durationCases
  write "ownlab-daemon" "reports" 75 reportCases
  write "ownlab-cli" "matching" 76 matchingCases
  write "ownlab-daemon" "sleep" 77 sleepCases
  write "ownlab-sched" "backoff" 8
    (return String.join ((List.range 12 ++ [31, 32, 63, 64, 4294967295]).map fun n =>
      s!"{n} = {backoff n}\n"))
