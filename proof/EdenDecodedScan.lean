prelude
import EdenBodyScan

/-! Bounded decoding and quoted-text conditions on original byte views. -/

namespace EdenDecodedScan

open EdenBodyScan (normalized)

/-- The route is a prefix after ASCII case folding on both operands. -/
def foldedPrefix (route bytes : List Nat) : Bool :=
  (normalized .ignoreAsciiCase route).isPrefixOf (normalized .ignoreAsciiCase bytes)

/-- A successful route check gives a prefix of the folded request target. -/
theorem foldedPrefixExact (route bytes : List Nat) :
    foldedPrefix route bytes = true ↔
      normalized .ignoreAsciiCase route <+: normalized .ignoreAsciiCase bytes := by
  simp [foldedPrefix]

/-- Recognize one ASCII hexadecimal digit. -/
def hexNibble (byte : Nat) : Option Nat :=
  if 48 ≤ byte && byte ≤ 57 then some (byte - 48)
  else if 65 ≤ byte && byte ≤ 70 then some (byte - 65 + 10)
  else if 97 ≤ byte && byte ≤ 102 then some (byte - 97 + 10)
  else none

/-- Decode a complete escape or consume one original byte when no escape can be decoded. -/
def decodedStep : List Nat → Option (Nat × List Nat)
  | [] => none
  | first :: rest =>
    if first == 37 then
      match rest with
      | high :: low :: remaining =>
        match hexNibble high, hexNibble low with
        | some upper, some lower => some (upper * 16 + lower, remaining)
        | _, _ => some (first, rest)
      | _ => some (first, rest)
    else some (first, rest)

/-- Every successful decoding step consumes at least one original byte. -/
theorem stepConsumes (input : List Nat) (byte : Nat) (rest : List Nat)
    (step : decodedStep input = some (byte, rest)) : rest.length < input.length := by
  cases input with
  | nil => simp [decodedStep] at step
  | cons first tail =>
    by_cases escape : first = 37
    · subst first
      cases tail with
      | nil => simp [decodedStep] at step; simp [← step.2]
      | cons high later =>
        cases later with
        | nil => simp [decodedStep] at step; simp [← step.2]
        | cons low remaining =>
          cases upper : hexNibble high <;> cases lower : hexNibble low <;>
            simp [decodedStep, upper, lower] at step <;>
            simp [← step.2] <;> omega
    · simp [decodedStep, escape] at step
      simp [← step.2]

/-- Follow the original input once, with one unit of fuel per decoding step. -/
def decodeFrom : Nat → List Nat → List Nat
  | 0, _ => []
  | fuel + 1, bytes =>
    match decodedStep bytes with
    | none => []
    | some (byte, rest) => byte :: decodeFrom fuel rest

/-- The byte count is an upper bound on the number of decoding steps. -/
def decode (bytes : List Nat) : List Nat :=
  decodeFrom bytes.length bytes

/-- Each emitted byte accounts for at least one consumed original byte. -/
theorem decodeFromBound (fuel : Nat) (bytes : List Nat) :
    (decodeFrom fuel bytes).length ≤ bytes.length := by
  induction fuel generalizing bytes with
  | zero => simp [decodeFrom]
  | succ fuel earlier =>
    cases step : decodedStep bytes with
    | none => simp [decodeFrom, step]
    | some result =>
      obtain ⟨byte, rest⟩ := result
      have shorter := stepConsumes bytes byte rest step
      have bound := earlier rest
      simp only [decodeFrom, step, List.length_cons]
      omega

/-- Once fuel covers the original input, extra fuel leaves the decoded view unchanged. -/
theorem decodeFromSufficient (fuel extra : Nat) (bytes : List Nat) (enough : bytes.length ≤ fuel) :
    decodeFrom (fuel + extra) bytes = decodeFrom fuel bytes := by
  induction fuel generalizing bytes with
  | zero =>
    have empty : bytes = [] := List.length_eq_zero_iff.mp (by omega)
    subst bytes
    cases extra <;> rfl
  | succ fuel earlier =>
    rw [Nat.succ_add]
    cases step : decodedStep bytes with
    | none => simp [decodeFrom, step]
    | some result =>
      obtain ⟨byte, rest⟩ := result
      have shorter := stepConsumes bytes byte rest step
      simp only [decodeFrom, step]
      rw [earlier rest (by omega)]

/-- The patch supplies the byte predicates for its decoded policy. -/
structure DecodedPolicy where
  /-- Rejects a byte regardless of the previous context. -/
  immediate : Nat → Bool
  /-- Enters the context used by the contextual checks. -/
  opensContext : Nat → Bool
  /-- Keeps the current context active without refusing. -/
  contextSafe : Nat → Bool
  /-- Rejects a byte when the context is active and the earlier checks miss. -/
  contextRefuse : Nat → Bool

/-- One policy transition either refuses or carries the next context. -/
def nextContext (rules : DecodedPolicy) (inside : Bool) (byte : Nat) : Option Bool :=
  if rules.immediate byte then none
  else if rules.opensContext byte then some true
  else if inside && rules.contextSafe byte then some true
  else if inside && rules.contextRefuse byte then none
  else some false

/-- Inspect the decoded region with the source's one-bit context. -/
def scanDecoded (rules : DecodedPolicy) : Bool → List Nat → Bool
  | _, [] => false
  | inContext, byte :: rest =>
    match nextContext rules inContext byte with
    | none => true
    | some next => scanDecoded rules next rest

/-- A refusal has a first rejecting step after zero or more continuing steps. -/
inductive Rejected (rules : DecodedPolicy) : Bool → List Nat → Prop where
  | here {inside byte rest} : nextContext rules inside byte = none →
      Rejected rules inside (byte :: rest)
  | later {inside next byte rest} : nextContext rules inside byte = some next →
      Rejected rules next rest → Rejected rules inside (byte :: rest)

/-- The Boolean scanner refuses exactly when the transition relation reaches a rejecting step. -/
theorem scanDecodedExact (rules : DecodedPolicy) (inside : Bool) (bytes : List Nat) :
    scanDecoded rules inside bytes = true ↔ Rejected rules inside bytes := by
  constructor
  · induction bytes generalizing inside with
    | nil => simp [scanDecoded]
    | cons byte rest earlier =>
      intro refused
      cases advance : nextContext rules inside byte with
      | none => exact .here advance
      | some next =>
        exact .later advance (earlier next (by simpa [scanDecoded, advance] using refused))
  · intro refused
    induction refused with
    | here advance => simp [scanDecoded, advance]
    | later advance _ earlier => simp [scanDecoded, advance, earlier]

/-- Check complete quoted spans against the declared byte predicate. -/
def domainText (accepts : Nat → Bool) : Bool → List Nat → Bool
  | inside, [] => !inside
  | inside, byte :: rest =>
    if byte == 34 then domainText accepts (!inside) rest
    else if inside then byte != 92 && accepts byte && domainText accepts true rest
    else domainText accepts false rest

/-- The original view ends outside quotes, with accepted ordinary bytes in quoted spans. -/
def AcceptedText (accepts : Nat → Bool) : Bool → List Nat → Prop
  | inside, [] => inside = false
  | inside, byte :: rest =>
    if byte = 34 then AcceptedText accepts (!inside) rest
    else (inside = true → byte ≠ 92 ∧ accepts byte = true) ∧ AcceptedText accepts inside rest

/-- The lexical check is equivalent to the quoted-span condition. -/
theorem domainTextExact (accepts : Nat → Bool) (inside : Bool) (bytes : List Nat) :
    domainText accepts inside bytes = true ↔ AcceptedText accepts inside bytes := by
  induction bytes generalizing inside with
  | nil => cases inside <;> simp [domainText, AcceptedText]
  | cons byte rest earlier =>
    by_cases quote : byte = 34 <;> cases inside <;>
      simp [domainText, AcceptedText, earlier, quote, and_assoc]

end EdenDecodedScan
