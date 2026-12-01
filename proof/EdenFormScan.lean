prelude
import EdenDecodedScan
import EdenHeaderScan

/-! Selection of bounded original fields and decoding for the declared guard policies. -/

namespace EdenFormScan

open EdenDecodedScan (decode foldedPrefix foldedPrefixExact hexNibble)
open EdenBodyScan (normalized)
open EdenHeaderScan (equalFolded)

/-- The form scanners use the original request-line suffix, including its trailing bytes. -/
def formTarget (frame : List Nat) : List Nat :=
  (EdenTargetScan.target frame).getD ((frame.takeWhile (· != 13)).drop 1)

/-- Selectors use a folded or literal name at a form edge, or a literal anywhere. -/
inductive NameMode where
  | foldedEdge
  | literalEdge
  | literalAnywhere

/-- Pair the name bytes with the scanner's match mode. -/
structure Name where
  /-- The complete key, including the source's value delimiter. -/
  key : List Nat
  /-- Whether to compare folded bytes and require a field edge. -/
  mode : NameMode

/-- Spaces, line endings and the form separator terminate values. -/
def valueByte (byte : Nat) : Bool :=
  byte != 38 && byte != 32 && byte != 13 && byte != 10

/-- A field name can start at index zero or after a form or query separator. -/
def fieldEdge (region : List Nat) (offset : Nat) : Bool :=
  offset == 0 || (region[offset - 1]?).any (fun byte => byte == 38 || byte == 63)

/-- Test one offset against the selected name mode. -/
def startsField (name : Name) (region : List Nat) (offset : Nat) : Bool :=
  let tail := region.drop offset
  match name.mode with
  | .foldedEdge => fieldEdge region offset && foldedPrefix name.key tail
  | .literalEdge => fieldEdge region offset && name.key.isPrefixOf tail
  | .literalAnywhere => name.key.isPrefixOf tail

/-- Search from the supplied offset for a complete name in the original region. -/
def fieldOffsets (name : Name) (region : List Nat) (cursor : Nat) : List Nat :=
  List.range' cursor (region.length + 1 - name.key.length - cursor)

/-- Read the original value after a complete name at the chosen offset. -/
def fieldValue (name : Name) (region : List Nat) (offset : Nat) : List Nat :=
  ((region.drop (offset + name.key.length)).takeWhile
    (fun byte => valueByte byte && match name.mode with
      | .literalAnywhere => byte != 34
      | _ => true))

/-- A selected field supplies an original value and the next search offset. -/
structure Field where
  /-- Index of its first original value byte. -/
  start : Nat
  /-- The original value up to the source's first separator. -/
  value : List Nat

/-- Find the first field at or after the previous value. -/
def firstField (name : Name) (region : List Nat) (cursor : Nat) : Option Field :=
  ((fieldOffsets name region cursor).find? (startsField name region)).map fun offset =>
    ⟨offset + name.key.length, fieldValue name region offset⟩

/-- Each first-field match advances beyond the input cursor when scanning resumes. -/
theorem firstFieldProgress (name : Name) (region : List Nat) (cursor : Nat) (field : Field)
    (found : firstField name region cursor = some field) :
    cursor < field.start + field.value.length + 1 := by
  cases examined : (fieldOffsets name region cursor).find? (startsField name region) with
  | none => simp [firstField, examined] at found
  | some offset =>
    have member := List.mem_of_find?_eq_some examined
    have within := List.mem_range'.mp member
    simp [firstField, examined] at found
    subst field
    change cursor < offset + name.key.length + (fieldValue name region offset).length + 1
    omega

/-- A value read at an offset belongs to the original suffix after the field name. -/
theorem fieldValuePrefix (name : Name) (region : List Nat) (offset : Nat) :
    fieldValue name region offset <+: region.drop (offset + name.key.length) := by
  simp [fieldValue, List.takeWhile_prefix]

/-- The complete selected field occupies an original range inside the source view. -/
theorem firstFieldBound (name : Name) (region : List Nat) (cursor : Nat) (field : Field)
    (found : firstField name region cursor = some field) :
    field.start + field.value.length ≤ region.length := by
  cases examined : (fieldOffsets name region cursor).find? (startsField name region) with
  | none => simp [firstField, examined] at found
  | some offset =>
    have member := List.mem_of_find?_eq_some examined
    have within := List.mem_range'.mp member
    simp at within
    simp [firstField, examined] at found
    subst field
    have boundedLength := (fieldValuePrefix name region offset).length_le
    simp only [List.length_drop] at boundedLength
    change offset + name.key.length + (fieldValue name region offset).length ≤ region.length
    omega

/-- Choose the first available name in priority order, preserving that name's first match. -/
def priorityField (region : List Nat) (cursor : Nat) : List Name → Option Field
  | [] => none
  | name :: rest =>
    match firstField name region cursor with
    | some field => some field
    | none => priorityField region cursor rest

/-- The priority search advances when it selects any of its candidate names. -/
theorem priorityFieldProgress (region : List Nat) (cursor : Nat) (names : List Name) (field : Field)
    (found : priorityField region cursor names = some field) :
    cursor < field.start + field.value.length + 1 := by
  induction names with
  | nil => simp [priorityField] at found
  | cons name rest earlier =>
    cases selected : firstField name region cursor with
    | none => exact earlier (by simpa [priorityField, selected] using found)
    | some next =>
      simp [priorityField, selected] at found
      subst field
      exact firstFieldProgress name region cursor next selected

/-- Once the cursor passes the original region, no complete field remains. -/
theorem priorityFieldPastEnd (region : List Nat) (cursor : Nat) (names : List Name)
    (past : region.length < cursor) : priorityField region cursor names = none := by
  induction names with
  | nil => rfl
  | cons name rest earlier =>
    have empty : region.length + 1 - name.key.length - cursor = 0 := by omega
    simp [priorityField, firstField, fieldOffsets, empty, earlier]

/-- Continue after the chosen original value until one value matches the rejection predicate. -/
def scanPriority (region : List Nat) (names : List Name) (reject : List Nat → Bool) :
    Nat → Nat → Bool
  | 0, _ => false
  | fuel + 1, cursor =>
    match priorityField region cursor names with
    | none => false
    | some field =>
      reject field.value || scanPriority region names reject fuel (field.start + field.value.length + 1)

/-- Extra steps leave the result unchanged once every original offset is covered. -/
theorem scanPriorityFuelSufficient (region : List Nat) (names : List Name) (reject : List Nat → Bool)
    (fuel extra cursor : Nat) (enough : region.length + 1 - cursor ≤ fuel) :
    scanPriority region names reject (fuel + extra) cursor =
      scanPriority region names reject fuel cursor := by
  induction fuel generalizing cursor with
  | zero =>
    have nothing := priorityFieldPastEnd region cursor names (by omega)
    cases extra <;> simp [scanPriority, nothing]
  | succ fuel earlier =>
    rw [Nat.succ_add]
    cases selected : priorityField region cursor names with
    | none => simp [scanPriority, selected]
    | some field =>
      have advances := priorityFieldProgress region cursor names field selected
      simp only [scanPriority, selected]
      rw [earlier _ (by omega)]

/-- A witness follows exactly the successive fields in the source's priority order. -/
inductive PriorityRejected (region : List Nat) (names : List Name) (reject : List Nat → Bool) :
    Nat → Nat → Prop where
  | here {fuel cursor field} : priorityField region cursor names = some field →
      reject field.value = true → PriorityRejected region names reject (fuel + 1) cursor
  | later {fuel cursor field} : priorityField region cursor names = some field →
      PriorityRejected region names reject fuel (field.start + field.value.length + 1) →
      PriorityRejected region names reject (fuel + 1) cursor

/-- Refusal requires a selected field that rejects within the bounded walk. -/
theorem scanPriorityExact (region : List Nat) (names : List Name) (reject : List Nat → Bool)
    (fuel cursor : Nat) :
    scanPriority region names reject fuel cursor = true ↔ PriorityRejected region names reject fuel cursor := by
  constructor
  · induction fuel generalizing cursor with
    | zero => simp [scanPriority]
    | succ fuel earlier =>
      intro matched
      cases found : priorityField region cursor names with
      | none => simp [scanPriority, found] at matched
      | some field =>
        simp [scanPriority, found] at matched
        rcases matched with positive | later
        · exact .here found positive
        · exact .later found (earlier _ later)
  · intro matched
    induction matched with
    | here found positive => simp [scanPriority, found, positive]
    | later found _ earlier => simp [scanPriority, found, earlier]

/-- The first selected field is decoded up to the discriminator's buffer limit. -/
def discriminator (name : List Nat) (expected region : List Nat) : Bool :=
  (firstField ⟨name, .foldedEdge⟩ region 0).any fun field =>
    equalFolded ((decode field.value).take 64) expected

/-- Either original region can supply the first matching discriminator. -/
def discriminatorIn (name expected frame body : List Nat) : Bool :=
  discriminator name expected frame || discriminator name expected body

/-- The policy scans the body after independently qualifying both declared discriminators. -/
structure PriorityPolicy where
  /-- Folded prefix of the original target. -/
  route : List Nat
  /-- Name and value of the first route discriminator. -/
  first : List Nat × List Nat
  /-- Name and value of the second route discriminator. -/
  second : List Nat × List Nat
  /-- Name of the first case-folded body field. -/
  primaryName : List Nat
  /-- Name of the second case-folded body field. -/
  alternateName : List Nat
  /-- Name of the last body field, compared literally. -/
  literalName : List Nat
  /-- Classifies an individual decoded byte. -/
  rejectByte : Nat → Bool
  /-- Classifies two adjacent decoded bytes. -/
  rejectPair : Nat → Nat → Bool

/-- The body scanner prefers either folded name before the literal name. -/
def PriorityPolicy.names (rules : PriorityPolicy) : List Name :=
  [⟨rules.primaryName, .foldedEdge⟩, ⟨rules.alternateName, .foldedEdge⟩,
    ⟨rules.literalName, .literalEdge⟩]

/-- Inspect individual bytes and complete adjacent pairs in the bounded decoding. -/
def rejectAdjacent (rules : PriorityPolicy) : List Nat → Bool
  | [] => false
  | [byte] => rules.rejectByte byte
  | first :: rest@(second :: _) =>
    rules.rejectByte first || rules.rejectPair first second || rejectAdjacent rules rest

/-- Compare the prioritized body fields only after both discriminators and the route qualify. -/
def priorityCheck (rules : PriorityPolicy) (target frame body : List Nat) : Bool :=
  foldedPrefix rules.route target &&
    discriminatorIn rules.first.1 rules.first.2 frame body &&
    discriminatorIn rules.second.1 rules.second.2 frame body &&
    scanPriority body rules.names (fun bytes => rejectAdjacent rules ((decode bytes).take 256))
      (body.length + 1) 0

/-- A matching route and both discriminators authorize the bounded body scan. -/
def PriorityMatch (rules : PriorityPolicy) (target frame body : List Nat) : Prop :=
  normalized .ignoreAsciiCase rules.route <+: normalized .ignoreAsciiCase target ∧
    (discriminator rules.first.1 rules.first.2 frame = true ∨
      discriminator rules.first.1 rules.first.2 body = true) ∧
    (discriminator rules.second.1 rules.second.2 frame = true ∨
      discriminator rules.second.1 rules.second.2 body = true) ∧
    PriorityRejected body rules.names (fun bytes => rejectAdjacent rules ((decode bytes).take 256))
      (body.length + 1) 0

/-- The executable check enforces the route, both discriminators and the selected field. -/
theorem priorityCheckExact (rules : PriorityPolicy) (target frame body : List Nat) :
    priorityCheck rules target frame body = true ↔ PriorityMatch rules target frame body := by
  simp [priorityCheck, PriorityMatch, foldedPrefixExact, discriminatorIn, scanPriorityExact, and_assoc]

/-- The decoded parser waits for a complete expression before classifying its operand. -/
inductive OperandState where
  | outside
  | operand (bytes : List Nat)
  | operator (bytes : List Nat)
  | argument (bytes : List Nat)

/-- The declared grammar classes for one decoded operand field. -/
structure OperandPolicy where
  /-- Folded prefix of the original target. -/
  route : List Nat
  /-- Original field name after a query or form edge. -/
  name : List Nat
  /-- Opens a new expression. -/
  opens : Nat → Bool
  /-- Separates the operand, operator and argument. -/
  separates : Nat → Bool
  /-- Closes the current expression. -/
  closes : Nat → Bool
  /-- Identifies permitted bytes of the operand. -/
  operandByte : Nat → Bool
  /-- Identifies permitted bytes of the operator. -/
  operatorByte : Nat → Bool
  /-- Classifies the retained operand after the expression closes. -/
  rejectOperand : List Nat → Bool

/-- Advance one byte. The stored operand is reversed and capped at 64 bytes. -/
def operandStep (rules : OperandPolicy) (state : OperandState) (byte : Nat) :
    Option OperandState :=
  match state with
  | .outside => some (if rules.opens byte then .operand [] else .outside)
  | .operand bytes =>
    if rules.operandByte byte then
      some (.operand (if bytes.length < 64 then byte :: bytes else bytes))
    else if rules.separates byte && !bytes.isEmpty then some (.operator bytes)
    else some .outside
  | .operator bytes =>
    if rules.operatorByte byte then some (.operator bytes)
    else if rules.separates byte then some (.argument bytes)
    else some .outside
  | .argument bytes =>
    if rules.closes byte then
      if rules.rejectOperand bytes.reverse then none else some .outside
    else if rules.opens byte then some .outside
    else some (.argument bytes)

/-- Absence of a next state marks a rejected complete expression. -/
def scanOperand (rules : OperandPolicy) : OperandState → List Nat → Bool
  | _, [] => false
  | state, byte :: rest =>
    match operandStep rules state byte with
    | none => true
    | some next => scanOperand rules next rest

/-- Count the original decoded bytes retained in any parser state. -/
def operandSize : OperandState → Nat
  | .outside => 0
  | .operand bytes | .operator bytes | .argument bytes => bytes.length

/-- The parser never retains more than the source's operand buffer can hold. -/
theorem operandStepBound (rules : OperandPolicy) (state next : OperandState) (byte : Nat)
    (bounded : operandSize state ≤ 64) (advanced : operandStep rules state byte = some next) :
    operandSize next ≤ 64 := by
  cases state <;> simp only [operandStep] at advanced
  all_goals split at advanced
  all_goals try split at advanced
  all_goals cases advanced
  all_goals simp [operandSize] at *
  all_goals omega

/-- Restrict inspection to the first selected field in one original region. -/
def operandIn (rules : OperandPolicy) (region : List Nat) : Bool :=
  (firstField ⟨rules.name, .foldedEdge⟩ region 0).any fun field =>
    scanOperand rules .outside (decode field.value)

/-- Operand inspection identifies the original field supplied to the decoder. -/
theorem operandInExact (rules : OperandPolicy) (region : List Nat) :
    operandIn rules region = true ↔
      ∃ field, firstField ⟨rules.name, .foldedEdge⟩ region 0 = some field ∧
        scanOperand rules .outside (decode field.value) = true := by
  cases found : firstField ⟨rules.name, .foldedEdge⟩ region 0 <;>
    simp [operandIn, found]

/-- Check the first selected field separately in the original frame and body. -/
def operandCheck (rules : OperandPolicy) (target frame body : List Nat) : Bool :=
  foldedPrefix rules.route target && (operandIn rules frame || operandIn rules body)

/-- One original region supplies its first matching field and a rejected decoded expression. -/
def OperandMatch (rules : OperandPolicy) (target frame body : List Nat) : Prop :=
  normalized .ignoreAsciiCase rules.route <+: normalized .ignoreAsciiCase target ∧
    ((∃ field, firstField ⟨rules.name, .foldedEdge⟩ frame 0 = some field ∧
      scanOperand rules .outside (decode field.value) = true) ∨
    (∃ field, firstField ⟨rules.name, .foldedEdge⟩ body 0 = some field ∧
      scanOperand rules .outside (decode field.value) = true))

/-- The check requires a matching route and rejection in one of the original regions. -/
theorem operandCheckExact (rules : OperandPolicy) (target frame body : List Nat) :
    operandCheck rules target frame body = true ↔ OperandMatch rules target frame body := by
  simp [operandCheck, OperandMatch, foldedPrefixExact, operandInExact]

/-- Interpret one byte in the standard Base64 alphabet. -/
def base64Value (byte : Nat) : Option Nat :=
  if 65 ≤ byte && byte ≤ 90 then some (byte - 65)
  else if 97 ≤ byte && byte ≤ 122 then some (byte - 97 + 26)
  else if 48 ≤ byte && byte ≤ 57 then some (byte - 48 + 52)
  else if byte == 43 then some 62
  else if byte == 47 then some 63
  else none

/-- The streaming decoder stops when a percent escape is incomplete or malformed. -/
def strictStep : List Nat → Option (Nat × List Nat)
  | [] => none
  | first :: rest =>
    if first != 37 then some (first, rest)
    else match rest with
      | high :: low :: tail => do
        let upper ← hexNibble high
        let lower ← hexNibble low
        pure (upper * 16 + lower, tail)
      | _ => none

/-- The patch provides its field name and decoded-byte recognizer. -/
structure EncodedPolicy where
  /-- Exact prefix of the original target. -/
  route : List Nat
  /-- Complete field name searched anywhere in the inspected views. -/
  name : List Nat
  /-- Initial state of the recognizer for each candidate field. -/
  initial : Nat
  /-- Advance the recognizer on one decoded byte. None signals refusal. -/
  next : Nat → Nat → Option Nat

/-- Decode one symbol at a time, retaining only the bits needed for the next byte. -/
def scanEncoded (rules : EncodedPolicy) : Nat → List Nat → Nat → Nat → Nat → Bool
  | 0, _, _, _, _ => false
  | fuel + 1, bytes, acc, bits, state =>
    match strictStep bytes with
    | none => false
    | some (byte, rest) =>
      if byte == 61 || byte == 13 || byte == 10 || byte == 32 || byte == 9 then
        scanEncoded rules fuel rest acc bits state
      else match base64Value byte with
        | none => false
        | some symbol =>
          let extended := acc * 64 + symbol
          if bits + 6 < 8 then scanEncoded rules fuel rest extended (bits + 6) state
          else
            let remaining := bits + 6 - 8
            match rules.next state ((extended / 2 ^ remaining) % 256) with
            | none => true
            | some next => scanEncoded rules fuel rest (extended % 2 ^ remaining) remaining next

/-- Search each complete field name and decode its bounded original value independently. -/
def encodedCheck (rules : EncodedPolicy) (region : List Nat) : Bool :=
  let name : Name := ⟨rules.name, .literalAnywhere⟩
  (fieldOffsets name region 0).any fun offset =>
    startsField name region offset &&
      let bytes := fieldValue name region offset
      scanEncoded rules bytes.length bytes 0 0 rules.initial

/-- Refusal names a field offset and a complete match in that field's original value. -/
def EncodedMatch (rules : EncodedPolicy) (region : List Nat) : Prop :=
  ∃ offset, offset ∈ fieldOffsets ⟨rules.name, .literalAnywhere⟩ region 0 ∧
    startsField ⟨rules.name, .literalAnywhere⟩ region offset = true ∧
    let bytes := fieldValue ⟨rules.name, .literalAnywhere⟩ region offset
    scanEncoded rules bytes.length bytes 0 0 rules.initial = true

/-- The scanner's Boolean result has a witness entirely in its original region. -/
theorem encodedCheckExact (rules : EncodedPolicy) (region : List Nat) :
    encodedCheck rules region = true ↔ EncodedMatch rules region := by
  simp [encodedCheck, EncodedMatch]

/-- The body has precedence. Each selected value remains in the region that supplied it. -/
def preferredField (name head body : List Nat) : Option Field :=
  (firstField ⟨name, .foldedEdge⟩ body 0).orElse
    (fun _ => firstField ⟨name, .foldedEdge⟩ head 0)

/-- A successful fallback requires that the primary region supplied no field. -/
def PreferredOriginal (name head body : List Nat) (field : Field) : Prop :=
  firstField ⟨name, .foldedEdge⟩ body 0 = some field ∨
    (firstField ⟨name, .foldedEdge⟩ body 0 = none ∧
      firstField ⟨name, .foldedEdge⟩ head 0 = some field)

/-- The selected original field obeys its declared source precedence. -/
theorem preferredFieldExact (name head body : List Nat) (field : Field) :
    preferredField name head body = some field ↔ PreferredOriginal name head body field := by
  cases found : firstField ⟨name, .foldedEdge⟩ body 0 <;>
    simp [preferredField, PreferredOriginal, found]

/-- Either the body or the original frame supplies a bounded value in its own coordinates. -/
theorem preferredFieldBound (name head body : List Nat) (field : Field)
    (found : PreferredOriginal name head body field) :
    field.start + field.value.length ≤ body.length ∨ field.start + field.value.length ≤ head.length := by
  rcases found with primary | ⟨_, fallback⟩
  · exact .inl (firstFieldBound ⟨name, .foldedEdge⟩ body 0 field primary)
  · exact .inr (firstFieldBound ⟨name, .foldedEdge⟩ head 0 field fallback)

/-- The qualified single-field policy supplies the bytes and predicates from the reviewed source. -/
structure PreferredPolicy where
  /-- Folded target route prefix. -/
  route : List Nat
  /-- First route discriminator name and expected value. -/
  first : List Nat × List Nat
  /-- Second route discriminator name and expected value. -/
  second : List Nat × List Nat
  /-- Field resolved against the body or original frame. -/
  name : List Nat
  /-- Classify the first decoded byte. -/
  leading : Nat → Bool
  /-- Classify a complete three-byte decoded window. -/
  triple : Nat → Nat → Nat → Bool
  /-- Classify the final two bytes and the preceding byte, if present. -/
  ending : Option Nat → Nat → Nat → Bool

/-- Inspect only complete three-byte windows and advance one decoded byte at a time. -/
def scansTriples (classify : Nat → Nat → Nat → Bool) : List Nat → Bool
  | first :: next@(second :: third :: _) => classify first second third || scansTriples classify next
  | _ => false

/-- Apply the value predicate to the bounded decoding used by the source evaluator. -/
def preferredValueRejected (rules : PreferredPolicy) (value : List Nat) : Bool :=
  let bytes := (decode value).take 256
  bytes.head?.any rules.leading || scansTriples rules.triple bytes ||
    match bytes.reverse with
    | last :: prior :: earlier => rules.ending earlier.head? prior last
    | _ => false

/-- Both discriminators are independent of the body-first value selection. -/
def preferredCheck (rules : PreferredPolicy) (head body : List Nat) : Bool :=
  foldedPrefix rules.route (formTarget head) &&
    discriminatorIn rules.first.1 rules.first.2 head body &&
    discriminatorIn rules.second.1 rules.second.2 head body &&
    (preferredField rules.name head body).any (fun field => preferredValueRejected rules field.value)

/-- Refusal requires the qualified route, two discriminators and the selected original field. -/
def PreferredMatch (rules : PreferredPolicy) (head body : List Nat) : Prop :=
  normalized .ignoreAsciiCase rules.route <+: normalized .ignoreAsciiCase (formTarget head) ∧
    (discriminator rules.first.1 rules.first.2 head = true ∨ discriminator rules.first.1 rules.first.2 body = true) ∧
    (discriminator rules.second.1 rules.second.2 head = true ∨ discriminator rules.second.1 rules.second.2 body = true) ∧
    ∃ field, PreferredOriginal rules.name head body field ∧ preferredValueRejected rules field.value = true

/-- The executable check implements the source-preserving decision condition. -/
theorem preferredCheckExact (rules : PreferredPolicy) (head body : List Nat) :
    preferredCheck rules head body = true ↔ PreferredMatch rules head body := by
  simp only [preferredCheck, PreferredMatch, Bool.and_eq_true, foldedPrefixExact,
    discriminatorIn, Bool.or_eq_true, and_assoc, ← preferredFieldExact]
  cases found : preferredField rules.name head body <;> simp

end EdenFormScan
