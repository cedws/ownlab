import Ownlab.Firewall

/-!
# The ruleset as netlink messages

What `ownlab-nft` sends the kernel for the rules in `Ownlab.Firewall`, byte for
byte. Nothing is proved about it: it is here so that the test vectors can compare
the ruleset the theorems are about with the one the Rust code builds.
-/

namespace Ownlab.Wire

open Nft Firewall

abbrev Bytes := List UInt8

/-- `n` in `w` bytes, the highest first. -/
def be (w n : Nat) : Bytes := (List.range w).reverse.map fun i => UInt8.ofNat (n >>> (8 * i))
/-- The lowest first, the order of the machines ownlab runs on. -/
def le (w n : Nat) : Bytes := (be w n).reverse

def ascii (s : List Char) : Bytes := s.map fun c => UInt8.ofNat c.toNat

/-- With zeros up to a multiple of four bytes. -/
def pad4 (b : Bytes) : Bytes := b ++ List.replicate ((4 - b.length % 4) % 4) 0

/-- To `n` bytes. -/
def padTo (n : Nat) (b : Bytes) : Bytes := b ++ List.replicate (n - b.length) 0

/-! ## Attributes -/

def attr (ty : Nat) (value : Bytes) : Bytes := pad4 (le 2 (4 + value.length) ++ le 2 ty ++ value)
def str (ty : Nat) (s : String) : Bytes := attr ty (ascii s.toList ++ [0])
def be32 (ty n : Nat) : Bytes := attr ty (be 4 n)
def nest (ty : Nat) (attrs : List Bytes) : Bytes := attr (ty ||| 0x8000) attrs.flatten

/-! ## Expressions -/

def expr (name : String) (body : List Bytes) : Bytes := nest 1 [str 1 name, nest 2 body]
/-- An expression without a body. -/
def bare (name : String) : Bytes := nest 1 [str 1 name]
def data (ty : Nat) (value : Bytes) : Bytes := nest ty [attr 1 value]

def metaLoad (key reg : Nat) : Bytes := expr "meta" [be32 2 key, be32 1 reg]
def ctLoad (key : Nat) : Bytes := expr "ct" [be32 2 key, be32 1 1]
def payload (base offset len reg : Nat) : Bytes :=
  expr "payload" [be32 1 reg, be32 2 base, be32 3 offset, be32 4 len]
/-- Compares the first register; `op` is 0 for equal, 1 for not. -/
def cmp (op : Nat) (value : Bytes) : Bytes := expr "cmp" [be32 1 1, be32 2 op, data 3 value]
def bitwise (mask : Bytes) : Bytes :=
  expr "bitwise" [be32 1 1, be32 2 1, be32 3 mask.length, data 4 mask,
    data 5 (List.replicate mask.length 0)]
def lookupIn (s : Set) (invert : Bool) : Bytes :=
  expr "lookup" ([str 1 s.name, be32 2 1, be32 4 s.id] ++ if invert then [be32 5 1] else [])

def network : Nat := 1
def transport : Nat := 2

def Field.width : Field → Nat
  | .iif | .oif | .src6 | .dst6 => 16
  | _ => 4

def loadField (reg : Nat) : Field → Bytes
  | .iif => metaLoad 6 reg
  | .oif => metaLoad 7 reg
  | .src4 => payload network 12 4 reg
  | .dst4 => payload network 16 4 reg
  | .src6 => payload network 8 16 reg
  | .dst6 => payload network 24 16 reg
  | .l4proto => metaLoad 16 reg
  | .dport => payload transport 2 2 reg

/-- `Reg::at`. -/
def register (offset : Nat) : Nat :=
  if offset % 16 == 0 then 1 + offset / 16 else 8 + offset / 4

def loadFields (offset : Nat) : List Field → List Bytes
  | [] => []
  | f :: fs => loadField (register offset) f :: loadFields (offset + Field.width f) fs

/-- The check that the packet is of a family, unless it was made already. -/
def family (checked : Option Family) (f : Family) : List Bytes :=
  if checked == some f then []
  else [metaLoad 15 1, cmp 0 [match f with | .v4 => 2 | .v6 => 10]]

def interface (key : Nat) : Interface → List Bytes
  | .is n => [metaLoad key 1, cmp 0 (padTo 16 (ascii n))]
  | .pre n => [metaLoad key 1, cmp 0 (ascii n)]
  | .notPre n => [metaLoad key 1, cmp 1 (ascii n)]

def l4proto (n : Nat) : List Bytes := [metaLoad 16 1, cmp 0 (be 1 n)]

def ctBit : CtState → Nat
  | .invalid => 1
  | .established => 2
  | .related => 4
  -- Not something ownlab's rules ask about.
  | .new | .untracked => 0

/-- A match's expressions, and the family checked for by then. -/
def ofMatch (checked : Option Family) : Match → List Bytes × Option Family
  | .iif i => (interface 6 i, checked)
  | .oif i => (interface 7 i, checked)
  | .ipv6 => (family checked .v6, some .v6)
  | .ethertypeIpv4 => ([metaLoad 1 1, cmp 0 (be 2 0x0800)], checked)
  | .ctState states =>
    ([ctLoad 0, bitwise (le 4 ((states.map ctBit).foldl (· ||| ·) 0)), cmp 1 (be 4 0)], checked)
  | .ctReply => ([ctLoad 1, cmp 0 [1]], checked)
  | .l4proto n => (l4proto n, checked)
  | .dport n => ([payload transport 2 2 1, cmp 0 (be 2 n)], checked)
  | .dest4 ip => (family checked .v4 ++ [payload network 16 4 1, cmp 0 (be 4 ip)], some .v4)
  | .icmpEchoRequest =>
    (family checked .v4 ++ l4proto 1 ++ [payload transport 0 1 1, cmp 0 [8]], some .v4)
  | .icmp6TypeIn s =>
    (family checked .v6 ++ l4proto 58 ++ [payload transport 0 1 1, lookupIn s false], some .v6)
  | .marked n => ([metaLoad 3 1, cmp 0 (le 4 n)], checked)
  | .lookup fields s invert =>
    let f := fields.findSome? Field.family
    let check := match f with
      | some f => family checked f
      | none => []
    (check ++ loadFields 0 fields ++ [lookupIn s invert], f.or checked)
  | .count => ([bare "counter"], checked)

def ofVerdict : Verdict → Bytes
  | .accept => expr "immediate" [be32 1 0, nest 2 [nest 2 [be32 1 1]]]
  | .drop => expr "immediate" [be32 1 0, nest 2 [nest 2 [be32 1 0]]]
  | .tcpReset => expr "reject" [be32 1 1, attr 2 [0]]
  | .adminProhibited => expr "reject" [be32 1 2, attr 2 [3]]
  | .queue n => expr "queue" [attr 1 (be 2 n), attr 2 (be 2 1)]
  | .masquerade => bare "masq"

def ofRule (r : Rule) : Bytes :=
  let (exprs, _) := r.conds.foldl (init := (([] : List Bytes), (none : Option Family)))
    fun (out, checked) m => let (es, checked) := ofMatch checked m; (out ++ es, checked)
  (exprs ++ [ofVerdict r.verdict]).flatten

/-! ## Sets -/

def KeyType.id : KeyType → Nat
  | .ifname => 41
  | .ip4 => 7
  | .ip6 => 8
  | .proto => 12
  | .service => 13
  | .icmpType => 29

def KeyType.len : KeyType → Nat
  | .ifname | .ip6 => 16
  | .ip4 => 4
  | .proto | .icmpType => 1
  | .service => 2

def ofKey (keys : List KeyType) (key : List Value) : Bytes :=
  let field (k : KeyType) (v : Value) : Bytes :=
    let b := match v with
      | .name n => ascii n
      | .num n => be (KeyType.len k) n
    if keys.length > 1 then pad4 (padTo (KeyType.len k) b) else b
  (List.zipWith field keys key).flatten

def ofElement (keys : List KeyType) (e : Element) : Bytes :=
  nest 1 ([nest 1 [attr 1 (ofKey keys e.key)]] ++
    (if e.intervalEnd then [be32 3 1] else []) ++
    (match e.timeout with | some ms => [attr 4 (be 8 ms)] | none => []) ++
    (match e.stop with | some k => [nest 10 [attr 1 (ofKey keys k)]] | none => []))

def table : String := "ownlab"

def ofSet (s : Set) : Bytes :=
  let concatenated := s.keys.length > 1
  let flags := (if s.anonymous then 3 else 0) + (if s.interval then 4 else 0) +
    (if s.interval && concatenated then 0x80 else 0) + (if s.timeout then 0x10 else 0)
  let len := if concatenated then (s.keys.map fun k => (KeyType.len k + 3) / 4 * 4).sum
    else (s.keys.map KeyType.len).sum
  ([str 1 table, str 2 s.name, be32 3 flags,
    be32 4 (s.keys.foldl (fun t k => t * 64 + KeyType.id k) 0), be32 5 len, be32 10 s.id] ++
    if s.interval && concatenated then
      [nest 9 [nest 2 (s.keys.map fun k => nest 1 [be32 1 (KeyType.len k)])]]
    else []).flatten

/-! ## Messages -/

/-- A message's type, flags, and attributes. -/
abbrev Raw := Nat × Nat × Bytes

def create : Nat := 0x400
def append : Nat := 0x800

def ofMessage : Message → List Raw
  | .set s =>
    (9, create, ofSet s) ::
      if s.elements.isEmpty then []
      else [(12, create, (str 1 table ++ str 2 s.name ++ be32 4 s.id ++
        nest 3 (s.elements.map (ofElement s.keys))))]
  | .chain name hook priority accept nat =>
    let hook := match hook with
      | .prerouting => 0
      | .input => 1
      | .forward => 2
      | .postrouting => 4
    let priority := (priority % (2 ^ 32 : Int)).toNat
    [(3, create, (str 1 table ++ str 3 name ++ be32 5 (if accept then 1 else 0) ++
      str 7 (if nat then "nat" else "filter") ++ nest 4 [be32 1 hook, be32 2 priority]))]
  | .rule chain r => [(6, create + append, str 1 table ++ str 2 chain ++ nest 4 [ofRule r])]

/-- With its header: the `seq`th message of the batch. -/
def frame (seq : Nat) : Raw → Bytes
  | (ty, flags, attrs) =>
    le 4 (20 + attrs.length) ++ le 2 (10 * 256 + ty) ++ le 2 (5 + flags) ++ le 4 seq ++ le 4 0 ++
      [1, 0, 0, 0] ++ attrs

/-- All of the batch's messages: the table is made anew, then filled. -/
def batch (P : Policy) (D : Runtime) : List Bytes :=
  let name := str 1 table
  let raws := [(0, create, name), (2, 0, name), (0, create, name)] ++
    (messages P D).flatMap ofMessage
  raws.zipIdx.map fun (raw, i) => frame (i + 1) raw

/-- FNV-1a, 32 bits: enough to tell which message differs. -/
def hash (b : Bytes) : UInt32 :=
  b.foldl (fun h x => (h ^^^ x.toUInt32) * 16777619) 2166136261

end Ownlab.Wire
