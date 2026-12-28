import Ownlab.Daemon
import Ownlab.Grants

/-!
# The text of policies (`Policy::parse` in `ownlab-api/src/policy.rs`, `net.rs`)

How a policy's lines are read, and how rules are written. IP addresses and ranges
are read and written by libraries, so they are an input here (`NetText`).
-/

namespace Ownlab.PolicyText

open Firewall (Proto)
open Policy (Name Port Access Group Target Rule)
open Grants (splitOnce splitOnce_append parsePort parseU16)

abbrev Text := List Char

/-! ## Strings -/

/-- `char::is_whitespace`. -/
def isSpace (c : Char) : Bool :=
  let n := c.toNat
  (9 ≤ n && n ≤ 13) || n == 32 || n == 0x85 || n == 0xA0 || n == 0x1680 ||
    (0x2000 ≤ n && n ≤ 0x200A) || n == 0x2028 || n == 0x2029 || n == 0x202F || n == 0x205F ||
    n == 0x3000

def trimStart (s : Text) : Text := s.dropWhile isSpace
def trim (s : Text) : Text := (trimStart (trimStart s).reverse).reverse

/-- `str::strip_prefix`. -/
def stripPrefix : Text → Text → Option Text
  | [], s => some s
  | _ :: _, [] => none
  | p :: ps, x :: xs => if p = x then stripPrefix ps xs else none

/-- `str::strip_suffix`, of one character. -/
def stripLast (c : Char) (s : Text) : Option Text :=
  if s.getLast? = some c then some s.dropLast else none

/-- `str::split_once`, at a string. -/
def splitStr (sep : Text) : Text → Option (Text × Text)
  | [] => none
  | x :: xs =>
    match stripPrefix sep (x :: xs) with
    | some rest => some ([], rest)
    | none => (splitStr sep xs).map fun (a, b) => (x :: a, b)

/-- `str::rsplit_once`. -/
def rsplitOnce (c : Char) (s : Text) : Option (Text × Text) :=
  (splitOnce c s.reverse).map fun (a, b) => (b.reverse, a.reverse)

/-- `str::split`. -/
def split (c : Char) : Text → List Text
  | [] => [[]]
  | x :: xs =>
    if x = c then [] :: split c xs
    else match split c xs with
      | [] => [[x]]
      | y :: ys => (x :: y) :: ys

def join : List Text → Text
  | [] => []
  | [a] => a
  | a :: as => a ++ ',' :: ' ' :: join as

def lowerChar (c : Char) : Char :=
  if 'A' ≤ c && c ≤ 'Z' then Char.ofNat (c.toNat + 32) else c

def digitChar (n : Nat) : Char := Char.ofNat (48 + n)

/-- A number in decimal. -/
def decimal (n : Nat) : Text :=
  if n < 10 then [digitChar n] else decimal (n / 10) ++ [digitChar (n % 10)]
termination_by n

/-! ## Reading -/

def protoText : Proto → Text
  | .tcp => "tcp".toList
  | .udp => "udp".toList

def parseProto (s : Text) : Option Proto :=
  if s = "tcp".toList then some .tcp else if s = "udp".toList then some .udp else none

/-- `PortSpec::from_str`. -/
def parsePortSpec (s : Text) : Option Port :=
  match splitOnce '/' s with
  | some (p, proto) => (parseProto proto).bind fun proto => (parsePort p).map (⟨·, proto⟩)
  | none => (parsePort s).map (⟨·, .tcp⟩)

/-- An address and how many bits of it count. -/
structure Net where
  family : Nft.Family
  addr : Nat
  length : Nat
  deriving DecidableEq, Repr

/-- How ranges, and addresses for ranges of one, are read (`IpNet`, `IpAddr`), and
how ranges are written. -/
structure NetText where
  parse : Text → Option Net
  print : Net → Text

inductive ETarget
  | host (h : Text)
  | net (n : Net)
  | any
  deriving DecidableEq, Repr

/-- `EgressRule`. -/
structure Egress where
  target : ETarget
  port : Port
  deriving DecidableEq, Repr

def isAlnum (c : Char) : Bool := isLower c || isDigit c || ('A' ≤ c && c ≤ 'Z')

/-- `is_hostname`. Characters stand for bytes in the length checks: names with any
others are refused anyway. -/
def isHostname (s : Text) : Bool :=
  !s.isEmpty && s.length ≤ 253 && (split '.' s).all fun l =>
    !l.isEmpty && l.length ≤ 63 && l.head? != some '-' && l.getLast? != some '-' &&
      l.all fun c => isAlnum c || c == '-'

/-- The name a wildcard is about, or the name itself. -/
def base (s : Text) : Text := (stripPrefix ['*', '.'] s).getD s

def unbracket (s : Text) : Text := ((stripPrefix ['['] s).bind (stripLast ']')).getD s

def parseTarget (N : NetText) (s : Text) : Option ETarget :=
  if s = ['*'] then some .any
  else match N.parse s with
    | some n => some (.net n)
    | none => if isHostname (base s) then some (.host (s.map lowerChar)) else none

/-- `EgressRule::from_str`. -/
def parseEgress (N : NetText) (s : Text) : Option Egress :=
  (rsplitOnce ':' s).bind fun (target, port) => (parsePortSpec port).bind fun port =>
    (parseTarget N (unbracket target)).map (⟨·, port⟩)

def keywords : List Text := ["internet".toList, "tailnet".toList, "bucket".toList]

/-- `keyword`. -/
def keyword (s word : Text) : Option Text :=
  (stripPrefix word s).filter fun rest =>
    match rest with
    | [] => true
    | c :: _ => c == ':' || isSpace c

def parseName (s : Text) : Option Name := if validName s then some (String.ofList s) else none

def addNew (out : List Name) (n : Name) : List Name := if n ∈ out then out else out ++ [n]

/-- `parse_group`. -/
def parseGroup (s : Text) : Option Group :=
  let s := trim s
  if s = ['*'] then some .all else
  let names := match stripPrefix ['{'] s with
    | some inner => (stripLast '}' inner).map fun l => ((split ',' l).map trim).filter (· ≠ [])
    | none => some [s]
  names.bind fun names =>
    if names = [] then none else
    (names.mapM fun n => if n ∈ keywords then none else parseName n).map fun ns =>
      .names (ns.foldl addNew [])

/-- `split_ports`. -/
def splitPorts (s : Text) : Option (Text × List Port) :=
  let ports (group ports : Text) : Option (Text × List Port) :=
    (((split ',' ports).map trim).mapM parsePortSpec).map fun ps => (trim group, ps)
  if s.head? = some '{' then
    (splitOnce '}' s).bind fun (a, b) =>
      match splitOnce ':' b with
      | none => some (s, [])
      | some (c, ps) => ports (a ++ '}' :: c) ps
  else match splitOnce ':' s with
    | none => some (s, [])
    | some (g, ps) => ports g ps

def parseAccess (s : Text) : Option Access :=
  if s = "read".toList then some .read
  else if s = "write".toList then some .write
  else if s = "read-write".toList then some .readWrite else none

def parseBucket (rest : Text) : Option Target :=
  match splitOnce '(' rest with
  | some (name, access) =>
    (stripLast ')' (trim access)).bind fun access => (parseAccess (trim access)).bind fun access =>
      (parseName (trim name)).map (.bucket · access)
  | none => (parseName (trim rest)).map (.bucket · .read)

def printPort (p : Port) : Text := decimal p.port ++ '/' :: protoText p.proto

/-- `EgressRule`'s `Display`. Rules are kept as this text. -/
def printEgress (N : NetText) (e : Egress) : Text :=
  (match e.target with
    | .host h => h
    | .net n => if n.family = .v6 then '[' :: N.print n ++ [']'] else N.print n
    | .any => ['*']) ++ ':' :: printPort e.port

def parseInternet (N : NetText) (rest : Text) : Option Target :=
  (stripPrefix [':'] (trimStart rest)).bind fun rest =>
    ((((split ',' rest).map trim).filter (· ≠ [])).mapM (parseEgress N)).bind fun es =>
      if es = [] then none else some (.internet (es.map fun e => String.ofList (printEgress N e)))

def parseTo (N : NetText) (s : Text) : Option Target :=
  match keyword s "internet".toList with
  | some rest => parseInternet N rest
  | none =>
    match stripPrefix "bucket:".toList s with
    | some rest => parseBucket rest
    | none =>
      if (keyword s "tailnet".toList).isSome then none else
      (splitPorts s).bind fun (g, ports) => (parseGroup g).map (.group · ports)

def parseFrom (s : Text) : Option Group :=
  if s = "tailnet".toList || s = "internet".toList || (stripPrefix "bucket:".toList s).isSome then none
  else parseGroup s

def Target.isGroup : Target → Bool
  | .group .. => true
  | _ => false

def parseSides (N : NetText) (left right : Text) (both : Bool) : Option Rule :=
  (parseFrom (trim left)).bind fun src => (parseTo N (trim right)).bind fun dst =>
    if both && !Target.isGroup dst then none else some ⟨src, dst, both⟩

/-- `parse_rule`. -/
def parseRule (N : NetText) (s : Text) : Option Rule :=
  match splitStr "<->".toList s with
  | some (l, r) => parseSides N l r true
  | none =>
    match splitStr "->".toList s with
    | some (l, r) => parseSides N l r false
    | none => none

/-- What a line of the policy says, without its comment. -/
def content (line : Text) : Text := trim ((split '#' line).headD [])

/-- `Policy::parse`, for the rules. -/
def parsePolicy (N : NetText) (src : Text) : List Rule :=
  (split '\n' src).filterMap fun line => parseRule N (content line)

/-! ## Writing -/

/-- `PolicyPort`: TCP goes without saying. -/
def shortPort (p : Port) : Text :=
  match p.proto with
  | .tcp => decimal p.port
  | .udp => decimal p.port ++ "/udp".toList

def dropTcp (s : Text) : Text := (stripPrefix "pct/".toList s.reverse).elim s List.reverse

def printGroup : Group → Text
  | .all => ['*']
  | .names [n] => n.toList
  | .names ns => '{' :: join (ns.map (·.toList)) ++ ['}']

def printTarget : Target → Text
  | .group g ports => printGroup g ++ if ports = [] then [] else ':' :: join (ports.map shortPort)
  | .internet ts => "internet: ".toList ++ join (ts.map fun t => dropTcp t.toList)
  | .bucket b access => "bucket:".toList ++ b.toList ++ match access with
    | .read => []
    | .write => " (write)".toList
    | .readWrite => " (read-write)".toList

/-- `Rule`'s `Display`. -/
def printRule (r : Rule) : Text :=
  printGroup r.src ++ (if r.both then " <-> ".toList else " -> ".toList) ++ printTarget r.dst

/-! ## Strings: what splitting and trimming do -/

theorem trim_of {s : Text} (h : ∀ c, s.head? = some c → isSpace c = false)
    (h' : ∀ c, s.getLast? = some c → isSpace c = false) : trim s = s := by
  have go : ∀ {s : Text}, (∀ c, s.head? = some c → isSpace c = false) → trimStart s = s := by
    intro s h
    cases s with
    | nil => rfl
    | cons x xs => simp [trimStart, h x rfl]
  unfold trim
  rw [go h, go (by simpa using h'), List.reverse_reverse]

theorem trim_space {s : Text} : trim (' ' :: s) = trim s := rfl

theorem trim_space_end {s : Text} (h : ∀ c, s.head? = some c → isSpace c = false) (h0 : s ≠ []) :
    trim (s ++ [' ']) = trim s := by
  cases s with
  | nil => exact absurd rfl h0
  | cons x xs =>
    have hx := h x rfl
    have e : isSpace ' ' = true := by decide
    simp [trim, trimStart, hx, e]

theorem stripPrefix_append (a b : Text) : stripPrefix a (a ++ b) = some b := by
  induction a with
  | nil => rfl
  | cons x a ih => simpa [stripPrefix] using ih

theorem stripPrefix_some {a s b : Text} (h : stripPrefix a s = some b) : s = a ++ b := by
  induction a generalizing s with
  | nil => simp [stripPrefix] at h; simp [h]
  | cons x a ih =>
    cases s with
    | nil => simp [stripPrefix] at h
    | cons y s =>
      simp only [stripPrefix] at h
      split at h
      · rename_i hx; rw [ih h, hx]; rfl
      · simp at h

theorem stripPrefix_none {x : Char} {a s : Text} (h : s.head? ≠ some x) :
    stripPrefix (x :: a) s = none := by
  cases s with
  | nil => rfl
  | cons y s =>
    have : x ≠ y := fun e => h (by simp [e])
    simp [stripPrefix, this]

theorem stripLast_append (s : Text) (c : Char) : stripLast c (s ++ [c]) = some s := by
  simp [stripLast]

theorem splitStr_none {x : Char} {sep s : Text} (h : x ∉ s) : splitStr (x :: sep) s = none := by
  induction s with
  | nil => rfl
  | cons y s ih =>
    simp only [List.mem_cons, not_or] at h
    rw [splitStr, stripPrefix_none (by simp [Ne.symm h.1]), ih h.2]
    rfl

theorem splitStr_first {x : Char} {sep a b : Text} (h : x ∉ a) :
    splitStr (x :: sep) (a ++ (x :: sep ++ b)) = some (a, b) := by
  induction a with
  | nil =>
    rw [List.nil_append, List.cons_append, splitStr, ← List.cons_append, stripPrefix_append]
  | cons y a ih =>
    simp only [List.mem_cons, not_or] at h
    rw [List.cons_append, splitStr, stripPrefix_none (by simp [Ne.symm h.1]), ih h.2]
    rfl

/-- `->`, after text that may have a `-` but no `>`. -/
theorem splitStr_arrow {a b : Text} (h : '>' ∉ a) :
    splitStr ['-', '>'] (a ++ ('-' :: '>' :: b)) = some (a, b) := by
  induction a with
  | nil => simp [splitStr, stripPrefix]
  | cons y a ih =>
    simp only [List.mem_cons, not_or] at h
    have hn : stripPrefix ['-', '>'] (y :: (a ++ '-' :: '>' :: b)) = none := by
      cases a with
      | nil => simp [stripPrefix]
      | cons z a =>
        simp only [List.mem_cons, not_or] at h
        simp [stripPrefix, h.2.1]
    rw [List.cons_append, splitStr, hn, ih h.2]
    rfl

theorem splitOnce_none {c : Char} {s : Text} (h : c ∉ s) : splitOnce c s = none := by
  induction s with
  | nil => rfl
  | cons x s ih =>
    simp only [List.mem_cons, not_or] at h
    simp [splitOnce, Ne.symm h.1, ih h.2]

theorem rsplitOnce_append {c : Char} {a b : Text} (h : c ∉ b) :
    rsplitOnce c (a ++ c :: b) = some (a, b) := by
  have : (a ++ c :: b).reverse = b.reverse ++ c :: a.reverse := by simp
  rw [rsplitOnce, this, splitOnce_append (by simpa using h)]
  simp

theorem split_ne_nil {c : Char} {s : Text} : split c s ≠ [] := by
  cases s with
  | nil => simp [split]
  | cons x s => unfold split; split <;> (try split) <;> simp

theorem split_cons {c x : Char} {s : Text} (h : x ≠ c) :
    ∃ y ys, split c s = y :: ys ∧ split c (x :: s) = (x :: y) :: ys := by
  cases hs : split c s with
  | nil => exact absurd hs split_ne_nil
  | cons y ys => exact ⟨y, ys, rfl, by simp [split, h, hs]⟩

theorem split_plain {c : Char} {a : Text} (h : c ∉ a) : split c a = [a] := by
  induction a with
  | nil => rfl
  | cons x a ih =>
    simp only [List.mem_cons, not_or] at h
    simp [split, Ne.symm h.1, ih h.2]

theorem split_append {c : Char} {a b : Text} : split c (a ++ c :: b) = split c a ++ split c b := by
  induction a with
  | nil => simp [split]
  | cons x a ih =>
    by_cases hx : x = c
    · subst hx; simp [split, ih]
    · obtain ⟨y, ys, h1, h2⟩ := split_cons (s := a) hx
      rw [h2, List.cons_append, split, ite_eq_right hx, ih, h1]
      rfl

/-- The characters of names, ports, and targets. -/
def okChar (c : Char) : Bool := isLower c || isDigit c || "-*.:/[]".toList.contains c

/-- Text of these characters only: without spaces, commas, or braces. -/
def Word (s : Text) : Prop := ∀ c ∈ s, okChar c = true

theorem okChar_space {c : Char} (h : okChar c = true) : isSpace c = false := by
  simp only [okChar, isLower, isDigit, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq,
    List.contains_iff_mem, Char.le_def, UInt32.le_iff_toNat_le] at h
  have e : c.toNat = c.val.toNat := rfl
  rcases h with (h | h) | h
  · simp at h
    simp only [isSpace, e, Bool.or_eq_false_iff, Bool.and_eq_false_iff, decide_eq_false_iff_not,
      beq_eq_false_iff_ne]
    omega
  · simp at h
    simp only [isSpace, e, Bool.or_eq_false_iff, Bool.and_eq_false_iff, decide_eq_false_iff_not,
      beq_eq_false_iff_ne]
    omega
  · simp at h; rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

theorem Word.not_mem {s : Text} (h : Word s) {c : Char} (hc : okChar c = false) : c ∉ s :=
  fun hm => by simp [h c hm] at hc

theorem Word.trim {s : Text} (h : Word s) : trim s = s :=
  trim_of (fun _ hc => okChar_space (h _ (List.mem_of_head? hc)))
    (fun _ hc => okChar_space (h _ (List.mem_of_getLast? hc)))

theorem Word.append {a b : Text} (ha : Word a) (hb : Word b) : Word (a ++ b) := fun c hc =>
  (List.mem_append.mp hc).elim (ha c) (hb c)

theorem split_join {items : List Text} (h0 : items ≠ []) (h : ∀ i ∈ items, Word i) :
    (split ',' (join items)).map trim = items := by
  match items, h0 with
  | [a], _ =>
    have ha := h a (by simp)
    simp [join, split_plain (ha.not_mem (c := ',') (by decide)), ha.trim]
  | a :: b :: rest, _ =>
    have ha := h a (by simp)
    have ih := split_join (items := b :: rest) (by simp) fun i hi => h i (List.mem_cons_of_mem _ hi)
    obtain ⟨y, ys, h1, h2⟩ := split_cons (c := ',') (x := ' ') (s := join (b :: rest)) (by decide)
    rw [join, split_append, split_plain (ha.not_mem (by decide)), h2]
    · rw [h1] at ih
      simp only [List.map_cons, List.map_append, List.map_nil, ha.trim, trim_space] at ih ⊢
      simp [ih]
    · simp

theorem join_chars {items : List Text} {c : Char} (hc : c ∈ join items) :
    c = ',' ∨ c = ' ' ∨ ∃ i ∈ items, c ∈ i := by
  match items with
  | [] => simp [join] at hc
  | [a] => exact .inr (.inr ⟨a, by simp, hc⟩)
  | a :: b :: rest =>
    rw [join] at hc
    · simp only [List.mem_append, List.mem_cons] at hc
      rcases hc with hc | hc | hc | hc
      · exact .inr (.inr ⟨a, by simp, hc⟩)
      · exact .inl hc
      · exact .inr (.inl hc)
      · rcases join_chars hc with h | h | ⟨i, hi, h⟩
        · exact .inl h
        · exact .inr (.inl h)
        · exact .inr (.inr ⟨i, List.mem_cons_of_mem _ hi, h⟩)
    · simp

theorem mapM_all {f : α → Option β} {g : α → β} {l : List α} (h : ∀ a ∈ l, f a = some (g a)) :
    l.mapM f = some (l.map g) := by
  induction l with
  | nil => rfl
  | cons a l ih =>
    simp [List.mapM_cons, h a (by simp), ih fun x hx => h x (List.mem_cons_of_mem _ hx)]

/-! ## Numbers -/

theorem digitChar_spec : ∀ n < 10, (digitChar n).isDigit = true ∧
    (digitChar n).toNat - '0'.toNat = n ∧ isDigit (digitChar n) = true := by decide

theorem decimal_spec (n : Nat) : decimal n ≠ [] ∧ (∀ c ∈ decimal n, c.isDigit = true ∧ isDigit c = true) ∧
    (decimal n).foldl (fun n c => 10 * n + (c.toNat - '0'.toNat)) 0 = n := by
  fun_induction decimal n with
  | case1 n h => have := digitChar_spec n h; simp_all
  | case2 n h ih =>
    obtain ⟨_, h2, h3⟩ := ih
    have := digitChar_spec (n % 10) (by omega)
    refine ⟨by simp, fun c hc => ?_, ?_⟩
    · rcases List.mem_append.mp hc with hc | hc
      · exact h2 c hc
      · simp at hc; subst hc; exact ⟨this.1, this.2.2⟩
    · rw [List.foldl_append, h3]
      simp only [List.foldl_cons, List.foldl_nil, this.2.1]
      omega

theorem decimal_word (n : Nat) : Word (decimal n) := fun c hc => by
  simp [okChar, ((decimal_spec n).2.1 c hc).2]

theorem decimal_not_mem (n : Nat) {c : Char} (hc : isDigit c = false) : c ∉ decimal n := fun hm => by
  simp [((decimal_spec n).2.1 c hm).2] at hc

theorem parsePort_decimal {n : Nat} (h0 : n ≠ 0) (h : n < 65536) : parsePort (decimal n) = some n := by
  obtain ⟨h1, h2, h3⟩ := decimal_spec n
  have hp : '+' ∉ decimal n := decimal_not_mem n (by decide)
  have : parseU16 (decimal n) = some n := by
    unfold parseU16
    split
    · rename_i heq; exact absurd (heq ▸ List.mem_cons_self) hp
    · simp only [h3, h, ↓reduceIte]
      rw [ite_eq_right]
      simp only [Bool.or_eq_true, decide_eq_true_eq, List.any_eq_true, not_or, not_exists, not_and]
      exact ⟨h1, fun c hc => by simp [(h2 c hc).1]⟩
  simp [parsePort, this, h0]

/-! ## Ports -/

def PortOk (p : Port) : Prop := p.port ≠ 0 ∧ p.port < 65536

theorem parsePort_ok {s : Text} {n : Nat} (h : parsePort s = some n) : n ≠ 0 ∧ n < 65536 := by
  obtain ⟨h1, h2⟩ := Option.filter_eq_some_iff.mp h
  refine ⟨by simpa using h2, ?_⟩
  unfold parseU16 at h1
  grind

theorem parsePortSpec_ok {s : Text} {p : Port} (h : parsePortSpec s = some p) : PortOk p := by
  unfold parsePortSpec at h
  split at h
  · obtain ⟨_, _, h⟩ := Option.bind_eq_some_iff.mp h
    obtain ⟨_, h', rfl⟩ := Option.map_eq_some_iff.mp h
    exact parsePort_ok h'
  · obtain ⟨_, h', rfl⟩ := Option.map_eq_some_iff.mp h
    exact parsePort_ok h'

theorem parse_printPort {p : Port} (h : PortOk p) : parsePortSpec (printPort p) = some p := by
  obtain ⟨n, proto⟩ := p
  rw [parsePortSpec, printPort, splitOnce_append (decimal_not_mem n (by decide))]
  simp only [parsePort_decimal h.1 h.2, Option.map_some]
  cases proto <;> rfl

theorem parse_shortPort {p : Port} (h : PortOk p) : parsePortSpec (shortPort p) = some p := by
  obtain ⟨n, proto⟩ := p
  cases proto with
  | udp => exact parse_printPort h
  | tcp =>
    simp only [parsePortSpec, shortPort, splitOnce_none (decimal_not_mem n (c := '/') (by decide)),
      parsePort_decimal h.1 h.2, Option.map_some]

theorem printPort_word (p : Port) : Word (printPort p) := by
  obtain ⟨n, proto⟩ := p
  refine (decimal_word n).append ?_
  cases proto
  · exact (by unfold Word; decide : Word "/tcp".toList)
  · exact (by unfold Word; decide : Word "/udp".toList)

theorem shortPort_word (p : Port) : Word (shortPort p) := by
  obtain ⟨n, proto⟩ := p
  cases proto with
  | tcp => exact decimal_word n
  | udp => exact printPort_word ⟨n, .udp⟩

theorem shortPort_colon (p : Port) : ':' ∉ shortPort p := by
  obtain ⟨n, proto⟩ := p
  have := decimal_not_mem n (c := ':') (by decide)
  cases proto <;> simp [shortPort, this]

theorem printPort_colon (p : Port) : ':' ∉ printPort p := by
  obtain ⟨n, proto⟩ := p
  have := decimal_not_mem n (c := ':') (by decide)
  cases proto <;> simp [printPort, protoText, this]

theorem shortPort_ne (p : Port) : shortPort p ≠ [] := by
  obtain ⟨n, proto⟩ := p
  have := (decimal_spec n).1
  cases proto <;> simp [shortPort, this]

/-! ## Internet targets -/

/-- The characters ranges are written with. -/
def netChar (c : Char) : Bool := isLower c || isDigit c || ":./".toList.contains c

/-- What is expected of the libraries: they can read what they write, which has no
unusual characters, and don't care about upper and lower case. -/
structure NetText.Lawful (N : NetText) : Prop where
  round : ∀ {s n}, N.parse s = some n → N.parse (N.print n) = some n
  chars : ∀ {s n}, N.parse s = some n → ∀ c ∈ N.print n, netChar c = true
  lower : ∀ {s}, N.parse (s.map lowerChar) = N.parse s

def TargetOk (N : NetText) : ETarget → Prop
  | .host h => h.map lowerChar = h ∧ isHostname (base h) = true ∧ N.parse h = none
  | .net n => ∃ s, N.parse s = some n
  | .any => True

def EgressOk (N : NetText) (e : Egress) : Prop := TargetOk N e.target ∧ PortOk e.port

theorem lowerChar_cases (c : Char) : ('A' ≤ c ∧ c ≤ 'Z' ∧ isLower (lowerChar c) = true) ∨
    (¬('A' ≤ c ∧ c ≤ 'Z') ∧ lowerChar c = c) := by
  by_cases h : 'A' ≤ c ∧ c ≤ 'Z'
  · refine .inl ⟨h.1, h.2, ?_⟩
    have h1 := h.1
    have h2 := h.2
    simp only [Char.le_def, UInt32.le_iff_toNat_le] at h1 h2
    have key : ∀ n < 91, 65 ≤ n → isLower (Char.ofNat (n + 32)) = true := by decide
    simp only [lowerChar, h.1, h.2, decide_true, Bool.and_self, ↓reduceIte]
    exact key c.toNat (Nat.lt_succ_of_le h2) h1
  · exact .inr ⟨h, by unfold lowerChar; rw [ite_eq_right]; simpa using h⟩

theorem upper_not_lower {c : Char} (h2 : c ≤ 'Z') : isLower c = false := by
  simp only [Char.le_def, UInt32.le_iff_toNat_le] at h2
  have e : 'Z'.val.toNat = 90 := rfl
  have e' : 'a'.val.toNat = 97 := rfl
  simp only [isLower, Bool.and_eq_false_iff, decide_eq_false_iff_not, Char.le_def,
    UInt32.le_iff_toNat_le]
  omega

theorem lowerChar_idem (c : Char) : lowerChar (lowerChar c) = lowerChar c := by
  rcases lowerChar_cases c with h | h
  · rcases lowerChar_cases (lowerChar c) with h' | h'
    · simp [upper_not_lower h'.2.1] at h
    · exact h'.2
  · rw [h.2, h.2]

/-- Characters that aren't letters are the same in lower case, and only they are. -/
theorem lowerChar_eq {c d : Char} (hd : isLower d = false) (hd' : lowerChar d = d) :
    lowerChar c = d ↔ c = d := by
  constructor
  · intro h
    rcases lowerChar_cases c with h' | h'
    · rw [h] at h'; simp [hd] at h'
    · rw [← h'.2, h]
  · rintro rfl; exact hd'

theorem lowerChar_label (c : Char) : (isAlnum (lowerChar c) || lowerChar c == '-') =
    (isAlnum c || c == '-') := by
  rcases lowerChar_cases c with h | h
  · simp [isAlnum, h.1, h.2.1, h.2.2]
  · rw [h.2]

theorem split_lower (s : Text) : split '.' (s.map lowerChar) = (split '.' s).map (·.map lowerChar) := by
  induction s with
  | nil => rfl
  | cons x s ih =>
    by_cases hx : x = '.'
    · subst hx
      have : lowerChar '.' = '.' := by decide
      simp [split, this, ih]
    · have hx' : lowerChar x ≠ '.' := fun h => hx ((lowerChar_eq (by decide) (by decide)).mp h)
      obtain ⟨y, ys, h1, h2⟩ := split_cons (s := s) hx
      rw [h2, List.map_cons, split, ite_eq_right hx', ih, h1]
      rfl

theorem isHostname_lower (s : Text) : isHostname (s.map lowerChar) = isHostname s := by
  have hm (o : Option Char) : (o.map lowerChar != some '-') = (o != some '-') := by
    cases o with
    | none => rfl
    | some c =>
      have := lowerChar_eq (c := c) (d := '-') (by decide) (by decide)
      rw [Bool.eq_iff_iff]
      simp [this]
  simp only [isHostname, List.isEmpty_map, List.length_map, split_lower, List.all_map]
  congr 2
  funext l
  simp only [Function.comp_apply, List.isEmpty_map, List.length_map, List.head?_map,
    List.getLast?_map, hm, List.all_map]
  congr 2
  funext c
  exact lowerChar_label c

theorem base_lower (s : Text) : base (s.map lowerChar) = (base s).map lowerChar := by
  have h1 (c : Char) := lowerChar_eq (c := c) (d := '*') (by decide) (by decide)
  have h2 (c : Char) := lowerChar_eq (c := c) (d := '.') (by decide) (by decide)
  unfold base
  match s with
  | [] => rfl
  | [x] => simp [stripPrefix, eq_comm (a := '*'), h1]
  | x :: y :: s =>
    by_cases h : x = '*' <;> by_cases h' : y = '.' <;>
      simp [stripPrefix, eq_comm (a := '*'), eq_comm (a := '.'), h1, h2, h, h']

theorem mem_split {c d : Char} {s : Text} (h : d ∈ s) : d = c ∨ ∃ l ∈ split c s, d ∈ l := by
  induction s with
  | nil => simp at h
  | cons x s ih =>
    by_cases hx : x = c
    · subst hx
      rcases List.mem_cons.mp h with rfl | h
      · exact .inl rfl
      · rcases ih h with h | ⟨l, hl, h⟩
        · exact .inl h
        · exact .inr ⟨l, by simp [split, hl], h⟩
    · obtain ⟨y, ys, h1, h2⟩ := split_cons (s := s) hx
      rw [h2]
      rcases List.mem_cons.mp h with rfl | h
      · exact .inr ⟨_, List.mem_cons_self, List.mem_cons_self⟩
      · rcases ih h with h | ⟨l, hl, h⟩
        · exact .inl h
        · rw [h1] at hl
          rcases List.mem_cons.mp hl with rfl | hl
          · exact .inr ⟨_, List.mem_cons_self, List.mem_cons_of_mem _ h⟩
          · exact .inr ⟨l, List.mem_cons_of_mem _ hl, h⟩

theorem hostname_chars {s : Text} (h : isHostname s = true) {c : Char} (hc : c ∈ s) :
    isAlnum c = true ∨ c = '-' ∨ c = '.' := by
  simp only [isHostname, Bool.and_eq_true, List.all_eq_true] at h
  rcases mem_split (c := '.') hc with h' | ⟨l, hl, h'⟩
  · exact .inr (.inr h')
  · have := (h.2 l hl).2 c h'
    simp only [Bool.or_eq_true, beq_iff_eq] at this
    exact this.elim .inl (.inr ∘ .inl)

theorem base_chars {s : Text} (h : isHostname (base s) = true) {c : Char} (hc : c ∈ s) :
    isAlnum c = true ∨ c = '-' ∨ c = '.' ∨ c = '*' := by
  have go {t : Text} (ht : isHostname t = true) (hc : c ∈ t) :=
    (hostname_chars ht hc).imp_right (·.imp_right (Or.inl (b := c = '*')))
  unfold base at h
  cases hs : stripPrefix ['*', '.'] s with
  | none => rw [hs] at h; exact go h hc
  | some t =>
    rw [hs] at h
    rw [stripPrefix_some hs] at hc
    simp only [List.cons_append, List.nil_append, List.mem_cons] at hc
    rcases hc with hc | hc | hc
    · exact .inr (.inr (.inr hc))
    · exact .inr (.inr (.inl hc))
    · exact go h hc

theorem host_word {h : Text} (hl : h.map lowerChar = h) (hh : isHostname (base h) = true) : Word h := by
  intro c hc
  have hlow : lowerChar c = c := by
    have : ∀ {l : Text}, l.map lowerChar = l → ∀ c ∈ l, lowerChar c = c := by
      intro l hl
      induction l with
      | nil => simp
      | cons x l ih =>
        simp only [List.map_cons, List.cons.injEq] at hl
        rintro c hc
        rcases List.mem_cons.mp hc with rfl | hc
        · exact hl.1
        · exact ih hl.2 c hc
    exact this hl c hc
  rcases base_chars hh hc with h | rfl | rfl | rfl
  · rcases lowerChar_cases c with h' | h'
    · rw [hlow] at h'; simp [upper_not_lower h'.2.1] at h'
    · simp only [isAlnum, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
      rcases h with (h | h) | h
      · simp [okChar, h]
      · simp [okChar, h]
      · exact absurd h h'.1
  all_goals decide

/-- An internet target without its port. -/
def targetText (N : NetText) : ETarget → Text
  | .host h => h
  | .net n => if n.family = .v6 then '[' :: N.print n ++ [']'] else N.print n
  | .any => ['*']

theorem printEgress_eq (N : NetText) (e : Egress) :
    printEgress N e = targetText N e.target ++ ':' :: printPort e.port := by
  obtain ⟨t, p⟩ := e; cases t <;> rfl

theorem netChar_ok {c : Char} (h : netChar c = true) : okChar c = true := by
  simp only [netChar, okChar, Bool.or_eq_true, List.contains_iff_mem] at h ⊢
  rcases h with h | h
  · exact .inl h
  · right; simp at h ⊢; grind

theorem targetText_word {N : NetText} (hN : N.Lawful) {t : ETarget} (h : TargetOk N t) :
    Word (targetText N t) := by
  cases t with
  | host h' => exact host_word h.1 h.2.1
  | any => exact (by unfold Word; decide : Word ['*'])
  | net n =>
    obtain ⟨s, hs⟩ := h
    have hw : Word (N.print n) := fun c hc => netChar_ok (hN.chars hs c hc)
    show Word (if n.family = .v6 then '[' :: N.print n ++ [']'] else N.print n)
    split
    · exact Word.append (a := ['[']) (by unfold Word; decide)
        (hw.append (by unfold Word; decide : Word [']']))
    · exact hw

theorem parse_target {N : NetText} (hN : N.Lawful) {t : ETarget} (h : TargetOk N t) :
    parseTarget N (unbracket (targetText N t)) = some t := by
  cases t with
  | any => rfl
  | host h' =>
    obtain ⟨h1, h2, h3⟩ := h
    have hb : '[' ∉ h' := fun hm => by
      rcases base_chars h2 hm with h | h | h | h <;> revert h <;> decide
    have hs : h' ≠ ['*'] := by rintro rfl; revert h2; decide
    have : unbracket h' = h' := by
      unfold unbracket
      rw [stripPrefix_none fun h => hb (List.mem_of_head? h)]; rfl
    simp [targetText, this, parseTarget, hs, h3, h2, h1]
  | net n =>
    obtain ⟨s, hs⟩ := h
    have hc := hN.chars hs
    have hstar : N.print n ≠ ['*'] := fun h => by
      have := hc '*' (by simp [h]); revert this; decide
    have : unbracket (targetText N (.net n)) = N.print n := by
      show unbracket (if n.family = .v6 then '[' :: N.print n ++ [']'] else N.print n) = N.print n
      split
      · have : ('[' :: N.print n ++ [']']) = ['['] ++ (N.print n ++ [']']) := rfl
        rw [this, unbracket, stripPrefix_append, Option.bind_some, stripLast_append]; rfl
      · unfold unbracket
        rw [stripPrefix_none fun h => by
          have := hc '[' (List.mem_of_head? h); revert this; decide]
        rfl
    rw [this, parseTarget, ite_eq_right hstar, hN.round hs]

theorem parse_egress {N : NetText} (hN : N.Lawful) {e : Egress} (h : EgressOk N e) {port : Text}
    (hp : ':' ∉ port) (hp' : parsePortSpec port = some e.port) :
    parseEgress N (targetText N e.target ++ ':' :: port) = some e := by
  simp [parseEgress, rsplitOnce_append hp, hp', parse_target hN h.1]

/-- **What rules are kept as says what they were read as.** -/
theorem parse_printEgress {N : NetText} (hN : N.Lawful) {e : Egress} (h : EgressOk N e) :
    parseEgress N (printEgress N e) = some e := by
  rw [printEgress_eq]
  exact parse_egress hN h (printPort_colon _) (parse_printPort h.2)

theorem dropTcp_print (N : NetText) (e : Egress) :
    dropTcp (printEgress N e) = targetText N e.target ++ ':' :: shortPort e.port := by
  obtain ⟨t, n, proto⟩ := e
  rw [printEgress_eq]
  have (a b : Text) : a ++ ':' :: (b ++ ['/', 't', 'c', 'p']) =
    (a ++ ':' :: b) ++ ['/', 't', 'c', 'p'] := by simp
  cases proto with
  | tcp =>
    show dropTcp (_ ++ ':' :: (decimal n ++ ['/', 't', 'c', 'p'])) = _
    rw [this, dropTcp, List.reverse_append]
    show (stripPrefix _ ("pct/".toList ++ _)).elim _ _ = _
    rw [stripPrefix_append]
    simp [shortPort]
  | udp =>
    show dropTcp (_ ++ ':' :: (decimal n ++ ['/', 'u', 'd', 'p'])) = _
    have (a b : Text) : a ++ ':' :: (b ++ ['/', 'u', 'd', 'p']) =
      (a ++ ':' :: b) ++ ['/', 'u', 'd', 'p'] := by simp
    simp [dropTcp, stripPrefix, shortPort]

theorem parseEgress_ok {N : NetText} (hN : N.Lawful) {s : Text} {e : Egress}
    (h : parseEgress N s = some e) : EgressOk N e := by
  obtain ⟨⟨t, port⟩, _, h⟩ := Option.bind_eq_some_iff.mp h
  obtain ⟨p, hp, h⟩ := Option.bind_eq_some_iff.mp h
  obtain ⟨t', ht, rfl⟩ := Option.map_eq_some_iff.mp h
  refine ⟨?_, parsePortSpec_ok hp⟩
  unfold parseTarget at ht
  split at ht
  · cases ht; trivial
  · split at ht
    · cases ht; exact ⟨_, ‹_›⟩
    · rename_i hn
      split at ht
      · rename_i hh
        cases ht
        refine ⟨?_, ?_, by rw [hN.lower]; exact hn⟩
        · simp [Function.comp_def, lowerChar_idem]
        · rw [base_lower, isHostname_lower]; exact hh
      · simp at ht

/-! ## Groups -/

theorem name_chars {s : Text} (h : validName s = true) {c : Char} (hc : c ∈ s) :
    isLower c = true ∨ isDigit c = true ∨ c = '-' := by
  unfold validName at h
  split at h
  · simp at h
  · simp only [Bool.and_eq_true] at h
    simpa [or_assoc] using List.all_eq_true.mp h.2 c hc

theorem name_word {s : Text} (h : validName s = true) : Word s := fun c hc => by
  rcases name_chars h hc with h | h | rfl
  · simp [okChar, h]
  · simp [okChar, h]
  · decide

theorem name_not_mem {s : Text} (h : validName s = true) {c : Char} (h1 : isLower c = false)
    (h2 : isDigit c = false) (h3 : c ≠ '-') : c ∉ s := fun hm => by
  rcases name_chars h hm with h | h | h <;> simp_all

theorem name_ne {s : Text} (h : validName s = true) : s ≠ [] := by rintro rfl; simp [validName] at h

def GroupOk : Group → Prop
  | .all => True
  | .names ns => ns ≠ [] ∧ ns.Nodup ∧ ∀ n ∈ ns, validName n.toList = true ∧ n.toList ∉ keywords

theorem addNew_nodup {out ns : List Name} (h : (out ++ ns).Nodup) :
    ns.foldl addNew out = out ++ ns := by
  induction ns generalizing out with
  | nil => simp
  | cons n ns ih =>
    have hn : n ∉ out := fun hm => by
      simp only [List.nodup_append, List.nodup_cons] at h
      exact h.2.2 n hm n (by simp) rfl
    rw [List.foldl_cons, addNew, ite_eq_right hn, ih (by simpa using h)]
    simp

theorem addNew_spec {out ns : List Name} (h : out.Nodup) :
    (ns.foldl addNew out).Nodup ∧ ∀ n, n ∈ ns.foldl addNew out ↔ n ∈ out ∨ n ∈ ns := by
  induction ns generalizing out with
  | nil => simp [h]
  | cons n ns ih =>
    have h' : (addNew out n).Nodup ∧ ∀ m, m ∈ addNew out n ↔ m ∈ out ∨ m = n := by
      unfold addNew
      split
      · exact ⟨h, by grind⟩
      · refine ⟨?_, by simp⟩
        simp only [List.nodup_append, h, List.nodup_cons, List.not_mem_nil, not_false_eq_true,
          List.nodup_nil, and_self, true_and, List.mem_singleton]
        rintro a ha _ rfl rfl
        contradiction
    obtain ⟨h1, h2⟩ := ih h'.1
    exact ⟨h1, fun m => by rw [List.foldl_cons, h2, h'.2, List.mem_cons, or_assoc]⟩

theorem names_read {ns : List Name}
    (h : ∀ n ∈ ns, validName n.toList = true ∧ n.toList ∉ keywords) :
    (ns.map (·.toList)).mapM (fun n => if n ∈ keywords then none else parseName n) = some ns := by
  induction ns with
  | nil => rfl
  | cons n ns ih =>
    have := h n (by simp)
    rw [List.map_cons, List.mapM_cons, ih fun x hx => h x (List.mem_cons_of_mem _ hx)]
    simp [this.1, this.2, parseName]

theorem printGroup_many {ns : List Name} (h : ∀ n, ns ≠ [n]) :
    printGroup (.names ns) = '{' :: join (ns.map (·.toList)) ++ ['}'] := by
  unfold printGroup
  split
  · simp_all
  · rename_i heq; exact absurd (Group.names.inj heq) (h _)
  · rename_i heq; rw [Group.names.inj heq]

/-- A group is written as `*`, a name, or names in braces. -/
theorem group_cases {g : Group} (h : GroupOk g) :
    (g = .all ∧ printGroup g = ['*']) ∨
    (∃ n, g = .names [n] ∧ printGroup g = n.toList ∧ validName n.toList = true ∧
      n.toList ∉ keywords) ∨
    (∃ ns, g = .names ns ∧ printGroup g = '{' :: join (ns.map (·.toList)) ++ ['}']) := by
  cases g with
  | all => exact .inl ⟨rfl, rfl⟩
  | names ns =>
    by_cases hn : ∃ n, ns = [n]
    · obtain ⟨n, rfl⟩ := hn
      exact .inr (.inl ⟨n, rfl, rfl, h.2.2 n (by simp)⟩)
    · exact .inr (.inr ⟨ns, rfl, printGroup_many fun n hn' => hn ⟨n, hn'⟩⟩)

theorem group_trim {g : Group} (h : GroupOk g) : trim (printGroup g) = printGroup g := by
  rcases group_cases h with ⟨_, h⟩ | ⟨n, _, h, hn, _⟩ | ⟨ns, _, h⟩ <;> rw [h]
  · rfl
  · exact (name_word hn).trim
  · refine trim_of (fun c hc => ?_) fun c hc => ?_
    · simp at hc; subst hc; decide
    · rw [List.getLast?_append] at hc; simp at hc; subst hc; decide

theorem parse_printGroup {g : Group} (h : GroupOk g) : parseGroup (printGroup g) = some g := by
  unfold parseGroup
  rw [group_trim h]
  rcases group_cases h with ⟨rfl, h'⟩ | ⟨n, rfl, h', hn, hk⟩ | ⟨ns, rfl, h'⟩ <;> rw [h']
  · rfl
  · have hs : n.toList ≠ ['*'] := fun e =>
      name_not_mem hn (c := '*') (by decide) (by decide) (by decide) (by simp [e])
    have hb : n.toList.head? ≠ some '{' := fun e =>
      name_not_mem hn (c := '{') (by decide) (by decide) (by decide) (List.mem_of_head? e)
    simp only [hs, ↓reduceIte, stripPrefix_none hb, Option.bind_some]
    have := names_read (ns := [n]) h.2.2
    simp only [List.map_cons, List.map_nil] at this
    simp [this, addNew]
  · obtain ⟨h0, hd, hv⟩ := h
    have hw : ∀ i ∈ ns.map (·.toList), Word i := by
      simp only [List.mem_map, forall_exists_index, and_imp]
      rintro _ n hn rfl; exact name_word (hv n hn).1
    have hne : ∀ i ∈ ns.map (·.toList), i ≠ [] := by
      simp only [List.mem_map, forall_exists_index, and_imp]
      rintro _ n hn rfl; exact name_ne (hv n hn).1
    have hs : ('{' :: join (ns.map (·.toList)) ++ ['}']) =
      ['{'] ++ (join (ns.map (·.toList)) ++ ['}']) := rfl
    have hf : (ns.map (·.toList)).filter (· ≠ []) = ns.map (·.toList) :=
      List.filter_eq_self.mpr fun i hi => by simpa using hne i hi
    simp only [hs, stripPrefix_append, stripLast_append, Option.map_some, Option.bind_some,
      split_join (by simpa using h0) hw, hf, names_read hv]
    simp [h0, addNew_nodup (out := []) (by simpa using hd)]

theorem parseGroup_ok {s : Text} {g : Group} (h : parseGroup s = some g) : GroupOk g := by
  unfold parseGroup at h
  simp only at h
  split at h
  · cases h; trivial
  · obtain ⟨names, _, h⟩ := Option.bind_eq_some_iff.mp h
    split at h
    · simp at h
    · rename_i h0
      obtain ⟨ns, hns, rfl⟩ := Option.map_eq_some_iff.mp h
      obtain ⟨h1, h2⟩ := addNew_spec (out := []) (ns := ns) (by simp)
      have hall : ∀ n ∈ ns, validName n.toList = true ∧ n.toList ∉ keywords := fun n hn => by
        obtain ⟨a, _, ha⟩ := Grants.mem_mapM hns hn
        split at ha
        · simp at ha
        · unfold parseName at ha
          split at ha
          · cases ha; simp_all
          · simp at ha
      refine ⟨fun e => h0 ?_, h1, fun n hn => hall n (by simpa using (h2 n).mp hn)⟩
      have : ns = [] := by
        cases ns with
        | nil => rfl
        | cons n ns => have := (h2 n).mpr (by simp); simp [e] at this
      subst this
      cases names with
      | nil => rfl
      | cons a as => simp [List.mapM_cons, Option.bind_eq_some_iff] at hns

/-! ## Rules -/

/-- It doesn't end in a space. -/
def Edge (s : Text) : Prop := ∀ c, s.getLast? = some c → isSpace c = false

theorem Word.edge {s : Text} (h : Word s) : Edge s := fun _ hc =>
  okChar_space (h _ (List.mem_of_getLast? hc))

theorem Edge.append (a : Text) {b : Text} (h : Edge b) (h0 : b ≠ []) : Edge (a ++ b) := by
  intro c hc
  rw [List.getLast?_append, List.getLast?_eq_some_getLast h0] at hc
  exact h c (by rw [List.getLast?_eq_some_getLast h0]; exact hc)

theorem join_edge {items : List Text} (h : ∀ i ∈ items, Word i ∧ i ≠ []) (h0 : items ≠ []) :
    Edge (join items) ∧ join items ≠ [] := by
  match items, h0 with
  | [a], _ => exact ⟨(h a (by simp)).1.edge, (h a (by simp)).2⟩
  | a :: b :: rest, _ =>
    obtain ⟨h1, h2⟩ := join_edge (items := b :: rest) (fun i hi => h i (List.mem_cons_of_mem _ hi))
      (by simp)
    have : join (a :: b :: rest) = (a ++ [',', ' ']) ++ join (b :: rest) := by simp [join]
    rw [this]
    exact ⟨h1.append _ h2, by simp⟩

def TargetWf (N : NetText) : Target → Prop
  | .group g ports => GroupOk g ∧ ∀ p ∈ ports, PortOk p
  | .internet ts => ts ≠ [] ∧ ∀ t ∈ ts, ∃ e, EgressOk N e ∧ t = String.ofList (printEgress N e)
  | .bucket b _ => validName b.toList = true

/-- A rule that a line can say. -/
def RuleOk (N : NetText) (r : Rule) : Prop :=
  GroupOk r.src ∧ TargetWf N r.dst ∧ (r.both = true → Target.isGroup r.dst = true)

/-- What follows a group. -/
def portsText (ports : List Port) : Text :=
  if ports = [] then [] else ':' :: join (ports.map shortPort)

theorem ports_read {ports : List Port} (h0 : ports ≠ []) (h : ∀ p ∈ ports, PortOk p) :
    ((split ',' (join (ports.map shortPort))).map trim).mapM parsePortSpec = some ports := by
  rw [split_join (by simpa using h0) (by
    simp only [List.mem_map, forall_exists_index, and_imp]
    rintro _ p _ rfl; exact shortPort_word p)]
  clear h0
  induction ports with
  | nil => rfl
  | cons p ps ih =>
    rw [List.map_cons, List.mapM_cons, ih fun x hx => h x (List.mem_cons_of_mem _ hx),
      parse_shortPort (h p (by simp))]
    rfl

theorem split_ports {g : Group} (hg : GroupOk g) {ports : List Port} (h : ∀ p ∈ ports, PortOk p) :
    splitPorts (printGroup g ++ portsText ports) = some (printGroup g, ports) := by
  have ht := group_trim hg
  -- Without braces: up to the first colon.
  have plain (hc : ':' ∉ printGroup g) (hb : (printGroup g).head? ≠ some '{') (h0 : printGroup g ≠ []) :
      splitPorts (printGroup g ++ portsText ports) = some (printGroup g, ports) := by
    have hb' : (printGroup g ++ portsText ports).head? ≠ some '{' := by
      cases hp : printGroup g with
      | nil => exact absurd hp h0
      | cons x xs => rw [hp] at hb; simpa using hb
    unfold splitPorts
    simp only [hb', ↓reduceIte]
    by_cases hp : ports = []
    · subst hp; simp [portsText, splitOnce_none hc]
    · simp [portsText, hp, splitOnce_append hc, ports_read hp h, ht]
  rcases group_cases hg with ⟨_, h'⟩ | ⟨n, _, h', hn, _⟩ | ⟨ns, rfl, h'⟩
  · exact plain (by rw [h']; decide) (by rw [h']; decide) (by rw [h']; decide)
  · refine plain ?_ (fun e => ?_) ?_ <;> rw [h'] at *
    · exact name_not_mem hn (by decide) (by decide) (by decide)
    · exact name_not_mem hn (c := '{') (by decide) (by decide) (by decide) (List.mem_of_head? e)
    · exact name_ne hn
  · have hc : '}' ∉ '{' :: join (ns.map (·.toList)) := by
      simp only [List.mem_cons, not_or]
      refine ⟨by decide, fun hm => ?_⟩
      rcases join_chars hm with h | h | ⟨_, hi, h⟩
      · revert h; decide
      · revert h; decide
      · obtain ⟨n, hn, rfl⟩ := List.mem_map.mp hi
        exact name_not_mem (hg.2.2 n hn).1 (by decide) (by decide) (by decide) h
    have hs : printGroup (.names ns) ++ portsText ports =
        ('{' :: join (ns.map (·.toList))) ++ '}' :: portsText ports := by simp [h']
    unfold splitPorts
    rw [hs, splitOnce_append hc]
    simp only [List.cons_append, List.head?_cons, ↓reduceIte, Option.bind_some]
    by_cases hp : ports = []
    · subst hp; simp [portsText, splitOnce, h']
    · rw [h'] at ht
      simp only [List.cons_append] at ht
      simp [portsText, hp, splitOnce, ports_read hp h, ht, h']

theorem portsText_head (ports : List Port) :
    portsText ports = [] ∨ ∃ t, portsText ports = ':' :: t := by
  unfold portsText; split
  · exact .inl rfl
  · exact .inr ⟨_, rfl⟩

/-- A name isn't mistaken for a keyword it starts with. -/
theorem keyword_name {n w tail : Text} (hn : validName n = true) (hw : ':' ∉ w) (h : n ≠ w)
    (ht : tail = [] ∨ ∃ t, tail = ':' :: t) : keyword (n ++ tail) w = none := by
  have hcol : ':' ∉ n := name_not_mem hn (by decide) (by decide) (by decide)
  have hsp : ∀ c ∈ n, isSpace c = false := fun c hc => okChar_space (name_word hn c hc)
  unfold keyword
  rw [Option.filter_eq_none_iff]
  intro rest hr
  have he := stripPrefix_some hr
  cases rest with
  | nil =>
    rcases ht with rfl | ⟨t, rfl⟩
    · simp at he; exact absurd he h
    · exact absurd (by rw [List.append_nil] at he; rw [← he]; simp) hw
  | cons c rest =>
    simp only [Bool.or_eq_true, beq_iff_eq]
    rintro (rfl | hc)
    · rcases ht with rfl | ⟨t, rfl⟩
      · rw [List.append_nil] at he; exact hcol (by rw [he]; simp)
      · exact h (split_unique hcol hw he).1
    · rcases ht with rfl | ⟨t, rfl⟩
      · rw [List.append_nil] at he
        have := hsp c (by rw [he]; simp)
        simp [this] at hc
      · rcases List.append_eq_append_iff.mp he with ⟨a, h1, h2⟩ | ⟨a, h1, h2⟩
        · cases a with
          | nil => simp at h2; rw [← h2.1] at hc; revert hc; decide
          | cons x a => simp at h2; exact hw (by rw [h1, ← h2.1]; simp)
        · cases a with
          | nil => simp at h2; rw [h2.1] at hc; revert hc; decide
          | cons x a =>
            simp at h2
            have := hsp x (by rw [h1]; simp)
            rw [← h2.1] at this; simp [this] at hc

theorem bucket_name {n tail : Text} (hn : validName n = true) (h : n ≠ "bucket".toList)
    (ht : tail = [] ∨ ∃ t, tail = ':' :: t) : stripPrefix "bucket:".toList (n ++ tail) = none := by
  have hcol : ':' ∉ n := name_not_mem hn (by decide) (by decide) (by decide)
  cases hr : stripPrefix "bucket:".toList (n ++ tail) with
  | none => rfl
  | some rest =>
    have he := stripPrefix_some hr
    have he' : n ++ tail = "bucket".toList ++ ':' :: rest := by rw [he]; simp
    rcases ht with rfl | ⟨t, rfl⟩
    · rw [List.append_nil] at he'; exact absurd (by rw [he']; simp) hcol
    · exact absurd (split_unique hcol (by decide) he').1 h

theorem not_keywords {s tail : Text} {g : Group} (hg : GroupOk g) (hs : s = printGroup g ++ tail)
    (ht : tail = [] ∨ ∃ t, tail = ':' :: t) :
    keyword s "internet".toList = none ∧ keyword s "tailnet".toList = none ∧
      stripPrefix "bucket:".toList s = none := by
  subst hs
  rcases group_cases hg with ⟨_, h'⟩ | ⟨n, _, h', hn, hk⟩ | ⟨ns, _, h'⟩ <;> rw [h']
  · exact ⟨rfl, rfl, rfl⟩
  · simp only [keywords, List.mem_cons, List.not_mem_nil, or_false, not_or] at hk
    exact ⟨keyword_name hn (by decide) hk.1 ht, keyword_name hn (by decide) hk.2.1 ht,
      bucket_name hn hk.2.2 ht⟩
  · exact ⟨rfl, rfl, rfl⟩

theorem parse_from {g : Group} (hg : GroupOk g) : parseFrom (printGroup g) = some g := by
  obtain ⟨h1, h2, h3⟩ := not_keywords hg (List.append_nil _).symm (.inl rfl)
  have ne {w : Text} (h : keyword (printGroup g) w = none) : printGroup g ≠ w := by
    rintro e
    have := stripPrefix_append w []
    rw [List.append_nil] at this
    rw [e, keyword, this] at h
    simp at h
  unfold parseFrom
  rw [decide_eq_false (ne h1), decide_eq_false (ne h2), h3, parse_printGroup hg]
  rfl

theorem egresses_read {N : NetText} (hN : N.Lawful) {es : List Egress} (h : ∀ e ∈ es, EgressOk N e) :
    (es.map fun e => targetText N e.target ++ ':' :: shortPort e.port).mapM (parseEgress N) =
      some es := by
  induction es with
  | nil => rfl
  | cons e es ih =>
    have he := h e (by simp)
    rw [List.map_cons, List.mapM_cons, ih fun x hx => h x (List.mem_cons_of_mem _ hx),
      parse_egress hN he (shortPort_colon _) (parse_shortPort he.2)]
    rfl

theorem parse_internet {N : NetText} (hN : N.Lawful) {ts : List Policy.EgressText}
    (h : TargetWf N (.internet ts)) :
    parseTo N (printTarget (.internet ts)) = some (.internet ts) := by
  obtain ⟨h0, h⟩ := h
  -- The rules the texts are of.
  have : ∃ es : List Egress, (∀ e ∈ es, EgressOk N e) ∧
      ts = es.map fun e => String.ofList (printEgress N e) := by
    clear h0
    induction ts with
    | nil => exact ⟨[], by simp, rfl⟩
    | cons t ts ih =>
      obtain ⟨es, h1, h2⟩ := ih fun x hx => h x (List.mem_cons_of_mem _ hx)
      obtain ⟨e, he, ht⟩ := h t (by simp)
      exact ⟨e :: es, by simpa [he] using h1, by simp [← h2, ht]⟩
  obtain ⟨es, hes, rfl⟩ := this
  replace h0 : es ≠ [] := by simpa using h0
  let text (e : Egress) : Text := targetText N e.target ++ ':' :: shortPort e.port
  have hw : ∀ i ∈ es.map text, Word i := by
    simp only [List.mem_map, forall_exists_index, and_imp]
    rintro _ e he rfl
    exact (targetText_word hN (hes e he).1).append
      (Word.append (a := [':']) (by unfold Word; decide) (shortPort_word _))
  have hs : printTarget (.internet (es.map fun e => String.ofList (printEgress N e))) =
      "internet".toList ++ ':' :: ' ' :: join (es.map text) := by
    simp [printTarget, dropTcp_print, Function.comp_def, text]
  obtain ⟨y, ys, h1, h2⟩ := split_cons (c := ',') (x := ' ') (s := join (es.map text)) (by decide)
  have hj := split_join (by simpa using h0) hw
  have hitems : (split ',' (' ' :: join (es.map text))).map trim = es.map text := by
    rw [h1] at hj
    rw [h2, List.map_cons, trim_space, ← List.map_cons, hj]
  have hf : (es.map text).filter (· ≠ []) = es.map text :=
    List.filter_eq_self.mpr (by simp [text])
  have hm : (es.map text).mapM (parseEgress N) = some es := egresses_read hN hes
  have hk : keyword ("internet".toList ++ ':' :: ' ' :: join (es.map text)) "internet".toList =
      some (':' :: ' ' :: join (es.map text)) := by
    rw [keyword, stripPrefix_append]; rfl
  have ht : stripPrefix [':'] (trimStart (':' :: ' ' :: join (es.map text))) =
      some (' ' :: join (es.map text)) := rfl
  rw [hs, parseTo, hk]
  simp only [parseInternet, ht, Option.bind_some, hitems, hf, hm, h0, ↓reduceIte]

theorem parse_bucket {N : NetText} {b : Name} {access : Access} (h : validName b.toList = true) :
    parseTo N (printTarget (.bucket b access)) = some (.bucket b access) := by
  have hw := name_word h
  have hp : '(' ∉ b.toList := hw.not_mem (by decide)
  have hn : parseName b.toList = some b := by simp [parseName, h]
  have hsp : trim (b.toList ++ [' ']) = b.toList := by
    rw [trim_space_end (fun c hc => okChar_space (hw c (List.mem_of_head? hc))) (name_ne h), hw.trim]
  have go (tail : Text) : parseTo N ("bucket:".toList ++ b.toList ++ tail) =
      parseBucket (b.toList ++ tail) := by
    have hk (w : Text) (hw : w.head? = some 'i') :
        keyword ("bucket:".toList ++ b.toList ++ tail) w = none := by
      cases w with
      | nil => simp at hw
      | cons x w =>
        simp at hw; subst hw
        rw [keyword, stripPrefix_none (by simp)]; rfl
    rw [parseTo, hk _ rfl]
    simp only [List.append_assoc, stripPrefix_append]
  have with' (word : Text) (hword : parseAccess (trim word) = some access)
      (hl : stripLast ')' (trim (word ++ [')'])) = some word) :
      parseBucket (b.toList ++ (' ' :: '(' :: (word ++ [')']))) = some (.bucket b access) := by
    have : b.toList ++ (' ' :: '(' :: (word ++ [')'])) =
        (b.toList ++ [' ']) ++ '(' :: (word ++ [')']) := by simp
    rw [parseBucket, this, splitOnce_append (by simp [hp])]
    simp only [hl, Option.bind_some, hword, hsp, hn, Option.map_some]
  cases access with
  | read =>
    show parseTo N ("bucket:".toList ++ b.toList ++ []) = _
    rw [go, List.append_nil, parseBucket, splitOnce_none hp]
    simp [hw.trim, hn]
  | write => exact (go _).trans (with' "write".toList rfl rfl)
  | readWrite => exact (go _).trans (with' "read-write".toList rfl rfl)

theorem parse_to {N : NetText} (hN : N.Lawful) {t : Target} (h : TargetWf N t) :
    parseTo N (printTarget t) = some t := by
  cases t with
  | internet ts => exact parse_internet hN h
  | bucket b access => exact parse_bucket h
  | group g ports =>
    obtain ⟨h1, h2, h3⟩ := not_keywords (s := printGroup g ++ portsText ports) h.1 rfl
      (portsText_head ports)
    show parseTo N (printGroup g ++ portsText ports) = _
    rw [parseTo, h1]
    simp only [h2, h3, split_ports h.1 h.2, Option.isSome_none, Bool.false_eq_true, ↓reduceIte,
      Option.bind_some, parse_printGroup h.1, Option.map_some]

/-- The characters rules are written with. -/
def ruleChar (c : Char) : Bool := okChar c || "{}, ()".toList.contains c

theorem ruleChar_ok {c : Char} (h : okChar c = true) : ruleChar c = true := by simp [ruleChar, h]

theorem join_ruleChars {items : List Text} (h : ∀ i ∈ items, Word i) {c : Char}
    (hc : c ∈ join items) : ruleChar c = true := by
  rcases join_chars hc with rfl | rfl | ⟨i, hi, hc⟩
  · decide
  · decide
  · exact ruleChar_ok (h i hi c hc)

theorem group_chars {g : Group} (hg : GroupOk g) {c : Char} (hc : c ∈ printGroup g) :
    ruleChar c = true := by
  rcases group_cases hg with ⟨_, h'⟩ | ⟨n, _, h', hn, _⟩ | ⟨ns, rfl, h'⟩ <;> rw [h'] at hc
  · simp at hc; subst hc; decide
  · exact ruleChar_ok (name_word hn c hc)
  · simp only [List.cons_append, List.mem_cons, List.mem_append, List.not_mem_nil, or_false] at hc
    rcases hc with rfl | hc | rfl
    · decide
    · refine join_ruleChars ?_ hc
      simp only [List.mem_map, forall_exists_index, and_imp]
      rintro _ n hn rfl; exact name_word (hg.2.2 n hn).1
    · decide

/-- A target's text: its characters, and that it has nothing to trim. -/
theorem target_text {N : NetText} (hN : N.Lawful) {t : Target} (h : TargetWf N t) :
    (∀ c ∈ printTarget t, ruleChar c = true) ∧ Edge (printTarget t) ∧
      trim (printTarget t) = printTarget t ∧ printTarget t ≠ [] := by
  suffices (∀ c ∈ printTarget t, ruleChar c = true) ∧ Edge (printTarget t) ∧
      (∀ c, (printTarget t).head? = some c → isSpace c = false) ∧ printTarget t ≠ [] from
    ⟨this.1, this.2.1, trim_of this.2.2.1 this.2.1, this.2.2.2⟩
  cases t with
  | bucket b access =>
    replace h : validName b.toList = true := h
    have hw : Word ("bucket:".toList ++ b.toList) :=
      Word.append (by unfold Word; decide) (name_word h)
    have he : printTarget (.bucket b access) = "bucket:".toList ++ b.toList ++ match access with
      | .read => []
      | .write => " (write)".toList
      | .readWrite => " (read-write)".toList := by cases access <;> rfl
    refine ⟨fun c hc => ?_, ?_, fun c hc => ?_, by simp [he]⟩
    · rw [he] at hc
      rcases List.mem_append.mp hc with hc | hc
      · exact ruleChar_ok (hw c hc)
      · revert hc
        cases access
        · simp
        · exact (by decide : ∀ c ∈ " (write)".toList, ruleChar c = true) c
        · exact (by decide : ∀ c ∈ " (read-write)".toList, ruleChar c = true) c
    · rw [he]
      cases access with
      | read => rw [List.append_nil]; exact hw.edge
      | write => exact Edge.append _ (by unfold Edge; simp; decide) (by decide)
      | readWrite => exact Edge.append _ (by unfold Edge; simp; decide) (by decide)
    · simp [he] at hc; subst hc; decide
  | internet ts =>
    obtain ⟨h0, h⟩ := h
    have hi : ∀ i ∈ ts.map (fun t => dropTcp t.toList), Word i ∧ i ≠ [] := by
      simp only [List.mem_map, forall_exists_index, and_imp]
      rintro _ t ht rfl
      obtain ⟨e, he, rfl⟩ := h t ht
      rw [String.toList_ofList, dropTcp_print]
      exact ⟨(targetText_word hN he.1).append
        (Word.append (a := [':']) (by unfold Word; decide) (shortPort_word _)), by simp⟩
    obtain ⟨h1, h2⟩ := join_edge hi (by simpa using h0)
    refine ⟨fun c hc => ?_, h1.append _ h2, fun c hc => ?_, by simp [printTarget]⟩
    · rcases List.mem_append.mp hc with hc | hc
      · exact (by decide : ∀ c ∈ "internet: ".toList, ruleChar c = true) c hc
      · exact join_ruleChars (fun i h => (hi i h).1) hc
    · simp [printTarget] at hc; subst hc; decide
  | group g ports =>
    show (∀ c ∈ printGroup g ++ portsText ports, _) ∧ Edge (printGroup g ++ portsText ports) ∧
      (∀ c, (printGroup g ++ portsText ports).head? = some c → _) ∧
      printGroup g ++ portsText ports ≠ []
    have hi : ∀ i ∈ ports.map shortPort, Word i ∧ i ≠ [] := by
      simp only [List.mem_map, forall_exists_index, and_imp]
      rintro _ p _ rfl; exact ⟨shortPort_word p, shortPort_ne p⟩
    have hg : Edge (printGroup g) ∧ (∀ c, (printGroup g).head? = some c → isSpace c = false) ∧
        printGroup g ≠ [] := by
      rcases group_cases h.1 with ⟨_, h'⟩ | ⟨n, _, h', hn, _⟩ | ⟨ns, _, h'⟩ <;> rw [h']
      · exact ⟨by unfold Edge; simp; decide, by simp; decide, by simp⟩
      · exact ⟨(name_word hn).edge, fun c hc => okChar_space (name_word hn c (List.mem_of_head? hc)),
          name_ne hn⟩
      · exact ⟨Edge.append _ (by unfold Edge; simp; decide) (by simp), by simp; decide, by simp⟩
    refine ⟨fun c hc => ?_, ?_, fun c hc => ?_, by simp [hg.2.2]⟩
    · rcases List.mem_append.mp hc with hc | hc
      · exact group_chars h.1 hc
      · unfold portsText at hc
        split at hc
        · simp at hc
        · rcases List.mem_cons.mp hc with rfl | hc
          · decide
          · exact join_ruleChars (fun i h => (hi i h).1) hc
    · unfold portsText
      split
      · rw [List.append_nil]; exact hg.1
      · rename_i hp
        obtain ⟨h1, h2⟩ := join_edge hi (by simpa using hp)
        exact Edge.append _ (Edge.append [':'] h1 h2) (by simp)
    · refine hg.2.1 c ?_
      cases hx : printGroup g with
      | nil => exact absurd hx hg.2.2
      | cons x xs => rw [hx] at hc; simpa using hc

theorem group_head {g : Group} (h : GroupOk g) :
    (∀ c, (printGroup g).head? = some c → isSpace c = false) ∧ printGroup g ≠ [] := by
  rcases group_cases h with ⟨_, h'⟩ | ⟨n, _, h', hn, _⟩ | ⟨ns, _, h'⟩ <;> rw [h']
  · exact ⟨by simp; decide, by simp⟩
  · exact ⟨fun c hc => okChar_space (name_word hn c (List.mem_of_head? hc)), name_ne hn⟩
  · exact ⟨by simp; decide, by simp⟩

theorem not_ruleChar {s : Text} (h : ∀ c ∈ s, ruleChar c = true) {c : Char}
    (hc : ruleChar c = false) : c ∉ s := fun hm => by simp [h c hm] at hc

/-- **A rule that is written reads back as the same rule.** So two different rules
are never written alike. -/
theorem parse_printRule {N : NetText} (hN : N.Lawful) {r : Rule} (h : RuleOk N r) :
    parseRule N (printRule r) = some r := by
  obtain ⟨src, dst, both⟩ := r
  obtain ⟨hs, hd, hb⟩ := h
  obtain ⟨hc, _, ht, _⟩ := target_text hN hd
  obtain ⟨hh, h0⟩ := group_head hs
  have hg : ∀ c ∈ printGroup src ++ [' '], ruleChar c = true := fun c hc => by
    rcases List.mem_append.mp hc with hc | hc
    · exact group_chars hs hc
    · simp at hc; subst hc; decide
  have hsides : parseSides N (printGroup src ++ [' ']) (' ' :: printTarget dst) both =
      some ⟨src, dst, both⟩ := by
    have hb' : (both && !Target.isGroup dst) = false := by
      cases both with
      | false => rfl
      | true => simp [hb rfl]
    rw [parseSides, trim_space_end hh h0, group_trim hs, parse_from hs, trim_space, ht]
    simp only [Option.bind_some, parse_to hN hd, hb', Bool.false_eq_true, ↓reduceIte]
  cases both with
  | true =>
    have : printRule ⟨src, dst, true⟩ =
        (printGroup src ++ [' ']) ++ ('<' :: ['-', '>'] ++ (' ' :: printTarget dst)) := by
      simp [printRule]
    rw [parseRule, this]
    show (match splitStr ('<' :: ['-', '>']) _ with | some (l, r) => _ | none => _) = _
    rw [splitStr_first (not_ruleChar hg (by decide))]
    exact hsides
  | false =>
    have he : printRule ⟨src, dst, false⟩ =
        (printGroup src ++ [' ']) ++ ('-' :: '>' :: (' ' :: printTarget dst)) := by
      simp [printRule]
    have hlt : '<' ∉ (printGroup src ++ [' ']) ++ ('-' :: '>' :: (' ' :: printTarget dst)) := by
      have h1 := not_ruleChar hg (c := '<') (by decide)
      have h2 := not_ruleChar hc (c := '<') (by decide)
      simp only [List.mem_append, List.mem_cons, not_or] at h1 ⊢
      exact ⟨h1, by decide, by decide, by decide, h2⟩
    rw [parseRule, he]
    show (match splitStr ('<' :: ['-', '>']) _ with | some (l, r) => _ | none => _) = _
    rw [splitStr_none hlt]
    show (match splitStr ['-', '>'] _ with | some (l, r) => _ | none => _) = _
    rw [splitStr_arrow (not_ruleChar hg (by decide))]
    exact hsides

/-! ## What is read is a rule that can be written -/

theorem parseName_ok {s : Text} {n : Name} (h : parseName s = some n) : validName n.toList = true := by
  unfold parseName at h
  split at h
  · cases h; simpa
  · simp at h

theorem ports_ok {l : List Text} {ps : List Port} (h : l.mapM parsePortSpec = some ps) :
    ∀ p ∈ ps, PortOk p := fun p hp => by
  obtain ⟨_, _, h⟩ := Grants.mem_mapM h hp
  exact parsePortSpec_ok h

theorem splitPorts_ok {s g : Text} {ps : List Port} (h : splitPorts s = some (g, ps)) :
    ∀ p ∈ ps, PortOk p := by
  have go {g' t : Text} (h : (((split ',' t).map trim).mapM parsePortSpec).map
      (fun ps => (trim g', ps)) = some (g, ps)) : ∀ p ∈ ps, PortOk p := by
    obtain ⟨_, h', he⟩ := Option.map_eq_some_iff.mp h
    cases he; exact ports_ok h'
  unfold splitPorts at h
  simp only at h
  split at h
  · obtain ⟨⟨a, b⟩, _, h⟩ := Option.bind_eq_some_iff.mp h
    simp only at h
    split at h
    · cases h; simp
    · exact go h
  · split at h
    · cases h; simp
    · exact go h

theorem parseTo_ok {N : NetText} (hN : N.Lawful) {s : Text} {t : Target}
    (h : parseTo N s = some t) : TargetWf N t := by
  unfold parseTo at h
  split at h
  · obtain ⟨_, _, h⟩ := Option.bind_eq_some_iff.mp h
    obtain ⟨es, hes, h⟩ := Option.bind_eq_some_iff.mp h
    split at h
    · simp at h
    · rename_i h0
      cases h
      refine ⟨by simpa using h0, fun t ht => ?_⟩
      obtain ⟨e, he, rfl⟩ := List.mem_map.mp ht
      obtain ⟨_, _, h⟩ := Grants.mem_mapM hes he
      exact ⟨e, parseEgress_ok hN h, rfl⟩
  · split at h
    · unfold parseBucket at h
      split at h
      · obtain ⟨_, _, h⟩ := Option.bind_eq_some_iff.mp h
        obtain ⟨_, _, h⟩ := Option.bind_eq_some_iff.mp h
        obtain ⟨_, h', rfl⟩ := Option.map_eq_some_iff.mp h
        exact parseName_ok h'
      · obtain ⟨_, h', rfl⟩ := Option.map_eq_some_iff.mp h
        exact parseName_ok h'
    · split at h
      · simp at h
      · obtain ⟨⟨g, ps⟩, hp, h⟩ := Option.bind_eq_some_iff.mp h
        obtain ⟨_, h', rfl⟩ := Option.map_eq_some_iff.mp h
        exact ⟨parseGroup_ok h', splitPorts_ok hp⟩

theorem parseRule_ok {N : NetText} (hN : N.Lawful) {s : Text} {r : Rule}
    (h : parseRule N s = some r) : RuleOk N r := by
  have go {a b : Text} {both : Bool} (h : parseSides N a b both = some r) : RuleOk N r := by
    obtain ⟨_, hs, h⟩ := Option.bind_eq_some_iff.mp h
    obtain ⟨dst, hd, h⟩ := Option.bind_eq_some_iff.mp h
    split at h
    · simp at h
    · rename_i hb
      cases h
      refine ⟨?_, parseTo_ok hN hd, fun h => ?_⟩
      · unfold parseFrom at hs
        split at hs
        · simp at hs
        · exact parseGroup_ok hs
      · simp only at h; simpa [h] using hb
  unfold parseRule at h
  split at h
  · exact go h
  · split at h
    · exact go h
    · simp at h

/-- **Writing a rule that was read loses nothing.** -/
theorem parse_print_parse {N : NetText} (hN : N.Lawful) {s : Text} {r : Rule}
    (h : parseRule N s = some r) : parseRule N (printRule r) = some r :=
  parse_printRule hN (parseRule_ok hN h)

/-! ## Whole policies -/

/-- **Each line stands for itself**: what one says, or a mistake in it, changes
nothing about the others. -/
theorem lines_apart {N : NetText} {a b : Text} :
    parsePolicy N (a ++ '\n' :: b) = parsePolicy N a ++ parsePolicy N b := by
  simp [parsePolicy, split_append]

/-- `Policy`'s `Display`. -/
def printPolicy (rs : List Rule) : Text := rs.flatMap fun r => printRule r ++ ['\n']

/-- **A policy that is written reads back as the same rules.** -/
theorem parse_printPolicy {N : NetText} (hN : N.Lawful) {rs : List Rule} (h : ∀ r ∈ rs, RuleOk N r) :
    parsePolicy N (printPolicy rs) = rs := by
  induction rs with
  | nil => rfl
  | cons r rs ih =>
    have hr := h r (by simp)
    obtain ⟨hc, he, _, h0⟩ := target_text hN hr.2.1
    obtain ⟨hh, h0'⟩ := group_head hr.1
    have hs : ∀ c ∈ printRule r, ruleChar c = true ∨ c = '<' ∨ c = '>' := fun c hc' => by
      simp only [printRule, List.append_assoc, List.mem_append] at hc'
      rcases hc' with hc' | hc' | hc'
      · exact .inl (group_chars hr.1 hc')
      · revert hc'
        cases r.both
        · exact (by decide : ∀ c ∈ " -> ".toList, ruleChar c = true ∨ c = '<' ∨ c = '>') c
        · exact (by decide : ∀ c ∈ " <-> ".toList, ruleChar c = true ∨ c = '<' ∨ c = '>') c
      · exact .inl (hc c hc')
    have hn : '\n' ∉ printRule r := fun hm => absurd (hs _ hm) (by decide)
    have hq : '#' ∉ printRule r := fun hm => absurd (hs _ hm) (by decide)
    have ht : trim (printRule r) = printRule r := by
      refine trim_of (fun c hc => hh c ?_) (Edge.append _ he h0)
      cases hx : printGroup r.src with
      | nil => exact absurd hx h0'
      | cons x xs => rw [printRule, hx] at hc; simpa using hc
    have : printPolicy (r :: rs) = printRule r ++ '\n' :: printPolicy rs := by simp [printPolicy]
    rw [this, lines_apart, ih fun x hx => h x (List.mem_cons_of_mem _ hx)]
    simp [parsePolicy, split_plain hn, content, split_plain hq, ht, parse_printRule hN hr]

/-! ## Up to the firewall -/

/-- What `network.rs` makes of an internet target. -/
def Egress.rule (e : Egress) : Daemon.EgressRule where
  target := match e.target with
    | .host h => .host h
    | .net n => match n.family with
      | .v4 => .range4 (Cidr.ofNat 32 n.addr n.length)
      | .v6 => .range6 (Cidr.ofNat 128 n.addr n.length)
    | .any => .any
  proto := e.port.proto
  port := e.port.port

/-- What the text of an internet target says. Texts that say nothing don't occur;
port 0 is none. -/
def egress (N : NetText) (t : Policy.EgressText) : Daemon.EgressRule :=
  ((parseEgress N t.toList).map Egress.rule).getD ⟨.any, .tcp, 0⟩

/-- **A rule is about the targets that its line has.** -/
theorem egress_print {N : NetText} (hN : N.Lawful) {e : Egress} (h : EgressOk N e) :
    egress N (String.ofList (printEgress N e)) = e.rule := by
  simp [egress, parse_printEgress hN h]

/-- The world as ownlab reads it: projects' policies are text. -/
structure Source where
  live : List Daemon.Instance
  /-- Its policy, its workloads and databases, and its buckets. -/
  projects : Name → Option (Text × List Name × List Name)
  restoring : Daemon.Instance → Bool

def Source.world (S : Source) (N : NetText) : Daemon.World where
  live := S.live
  projects p := (S.projects p).map fun (src, ws, bs) => ⟨parsePolicy N src, ws, bs⟩
  restoring := S.restoring
  egress := egress N

/-- Some line of the text says the rule. -/
theorem mem_parsePolicy {N : NetText} {src : Text} {r : Rule} :
    r ∈ parsePolicy N src ↔ ∃ line ∈ split '\n' src, parseRule N (content line) = some r := by
  simp [parsePolicy]

open Firewall in
/-- **From the policy's text to the kernel.** A packet that opens a connection from
one instance to another is only forwarded if a line of their project's policy
reads as a rule that permits it. -/
theorem isolation {S : Source} {N : NetText} {D : Runtime} {p : Nft.Packet}
    (hu : (S.world N).Unique) (hl : (S.world N).Routable)
    (hwf : WellFormed (S.world N).compute p) (hct : p.ct = .new) (hi : isTap p.iif)
    (ho : isTap p.oif) (hpre : runPrerouting (S.world N).compute p = .accept)
    (hfwd : runForward (S.world N).compute D p = .accept) :
    ∃ a ∈ S.live, ∃ b ∈ S.live, (∃ n ∈ a.nets, n.tap = p.iif ∧ n.ip6 = some p.src) ∧
      b.Has6 p.dst ∧ a.project = b.project ∧ S.restoring b = false ∧
      ∃ src ws bs, S.projects a.project = some (src, ws, bs) ∧ a.workload ∈ ws ∧ b.workload ∈ ws ∧
        ∃ line ∈ split '\n' src, ∃ r, parseRule N (content line) = some r ∧
          ∃ port, r.Permits ws a.workload b.workload port ∧ Daemon.IsPort p port := by
  obtain ⟨a, ha, b, hb, h1, h2, h3, h4, P, hP, hap, hbp, r, hr, port, h5, h6⟩ :=
    Daemon.isolation hu hl hwf hct hi ho hpre hfwd
  obtain ⟨⟨src, ws, bs⟩, hS, rfl⟩ := Option.map_eq_some_iff.mp hP
  obtain ⟨line, hline, hr⟩ := mem_parsePolicy.mp hr
  exact ⟨a, ha, b, hb, h1, h2, h3, h4, src, ws, bs, hS, hap.2, hbp.2, line, hline, r, hr, port, h5,
    h6⟩

end Ownlab.PolicyText
