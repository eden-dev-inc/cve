prelude
import EdenBodyScan

/-! Request decisions whose route and readiness checks precede the final scan. -/

namespace EdenEarlyScan

open EdenTargetScan (Decision target)
open EdenBodyScan (Input containsSignature containsSignatureExact BoundedSignature
  normalized normalizedLength readBody)

/-- The source evaluator selects the original frame, first line or original body. -/
inductive Policy where
  | absentFrameMarkers (route : List Nat) (signatures : List (List Nat))
  | framePrefixBody (route : List Nat) (required : Option (List Nat)) (signatures : List (List Nat))
  | lineScopeBody (route qualifier : List Nat) (signatures : List (List Nat))
  | frameField (route label decoration expected : List Nat)

/-- Select the route from the region used by this evaluator. -/
def selectRoute (policy : Policy) (head : List Nat) : Option Bool :=
  match policy with
  | .absentFrameMarkers route _ | .frameField route _ _ _ =>
    (target head).map route.isPrefixOf
  | .framePrefixBody route _ _ => some (route.isPrefixOf head)
  | .lineScopeBody route qualifier _ =>
    let line := head.takeWhile (· != 13)
    some (route.isPrefixOf line && containsSignature .exact line qualifier)

/-- The frame-field evaluator waits for completeness before selecting a route. -/
def completesBeforeRoute : Policy → Bool
  | .frameField .. => true
  | _ => false

/-- An SDK observation either supplies bytes or returns a decision before the scan. -/
inductive Selection where
  | failure
  | needMore
  | outsideScope
  | available (bytes : List Nat)

/-- Read only the original body view after its range and byte gates. -/
def observedBody (input : Input) : Selection :=
  match readBody input with
  | .failure => .failure
  | .needMore => .needMore
  | .outsideScope => .outsideScope
  | .body bytes => .available bytes

/-- Route, completeness, and body observations follow source order.
    A target-based policy models decisions on SDK-qualified request lines. -/
def select (policy : Policy) (input : Input) : Option Selection :=
  match input.headers with
  | .unavailable => some .failure
  | .pending => some .needMore
  | .ready _ =>
    if completesBeforeRoute policy && !input.complete then some .needMore
    else (selectRoute policy input.head).map fun inScope =>
      if !inScope then .outsideScope
      else if !input.complete then .needMore
      else match policy with
      | .absentFrameMarkers .. | .frameField .. => .available input.head
      | .framePrefixBody .. | .lineScopeBody .. => observedBody input

/-- Find the first full, case-folded occurrence of the field label. -/
def firstField (frame label : List Nat) : Option Nat :=
  let needle := normalized .ignoreAsciiCase label
  let bytes := normalized .ignoreAsciiCase frame
  if needle.isEmpty then none
  else (List.range (bytes.length + 1 - needle.length)).find?
    (fun offset => needle.isPrefixOf (bytes.drop offset))

/-- A located label ends within the original frame. -/
theorem firstFieldBound (frame label : List Nat) (offset : Nat)
    (located : firstField frame label = some offset) :
    offset + label.length ≤ frame.length := by
  simp only [firstField, normalizedLength] at located
  split at located
  · cases located
  · have within := List.mem_range.mp (List.mem_of_find?_eq_some located)
    omega

/-- The field scanner skips spaces and horizontal tabs before examining a value. -/
def isSpace (byte : Nat) : Bool :=
  byte == 32 || byte == 9

/-- Consume the bytes before the first CRLF, with the source loop's one-byte lookahead. -/
def fieldLine : List Nat → List Nat
  | first :: next@(second :: _) =>
    if first == 13 && second == 10 then [] else first :: fieldLine next
  | _ => []

/-- The value returned by the one-byte lookahead is a prefix of its original view. -/
theorem fieldLinePrefix (bytes : List Nat) : fieldLine bytes <+: bytes := by
  induction bytes with
  | nil => simp [fieldLine]
  | cons first rest earlier =>
    cases rest with
    | nil => simp [fieldLine]
    | cons second tail =>
      simp only [fieldLine]
      split
      · simp
      · obtain ⟨remaining, equals⟩ := earlier
        exact ⟨remaining, congrArg (List.cons first) equals⟩

/-- Extract the original field value and remove one leading decoration when present. -/
def fieldValue (frame label decoration : List Nat) : Option (List Nat) :=
  (firstField frame label).map fun offset =>
    let bytes := fieldLine ((frame.drop (offset + label.length)).dropWhile isSpace)
    if decoration.isPrefixOf bytes then bytes.drop decoration.length else bytes

/-- The scan checks exactly the policy predicate in the selected original bytes. -/
def check (policy : Policy) (bytes : List Nat) : Bool :=
  match policy with
  | .absentFrameMarkers _ signatures =>
    signatures.all fun signature => !containsSignature .ignoreAsciiCase bytes signature
  | .framePrefixBody _ required signatures =>
    (required.map (containsSignature .exact bytes)).getD true &&
      signatures.any (containsSignature .exact bytes)
  | .lineScopeBody _ _ signatures => signatures.any (containsSignature .exact bytes)
  | .frameField _ label decoration expected => fieldValue bytes label decoration == some expected

/-- Each matching signature occupies a complete window in its selected region. -/
def Refuses (policy : Policy) (bytes : List Nat) : Prop :=
  match policy with
  | .absentFrameMarkers _ signatures =>
    ∀ signature ∈ signatures, ¬ BoundedSignature .ignoreAsciiCase bytes signature
  | .framePrefixBody _ required signatures =>
    (∀ signature, required = some signature → BoundedSignature .exact bytes signature) ∧
      ∃ signature, signature ∈ signatures ∧ BoundedSignature .exact bytes signature
  | .lineScopeBody _ _ signatures =>
    ∃ signature, signature ∈ signatures ∧ BoundedSignature .exact bytes signature
  | .frameField _ label decoration expected => fieldValue bytes label decoration = some expected

/-- The scan result is equivalent to its bounded matching or field predicate. -/
theorem checkExact (policy : Policy) (bytes : List Nat) :
    check policy bytes = true ↔ Refuses policy bytes := by
  cases policy with
  | absentFrameMarkers route signatures =>
    simp only [check, Refuses, List.all_eq_true]
    constructor
    · intro allMissing signature member found
      have scanned := (containsSignatureExact _ _ _).mpr found
      have missing := allMissing signature member
      simp [scanned] at missing
    · intro allMissing signature member
      cases found : containsSignature .ignoreAsciiCase bytes signature with
      | false => rfl
      | true => exact (allMissing signature member ((containsSignatureExact _ _ _).mp found)).elim
  | framePrefixBody route required signatures =>
    cases required <;> simp [check, Refuses, containsSignatureExact]
  | lineScopeBody route qualifier signatures => simp [check, Refuses, containsSignatureExact]
  | frameField route label decoration expected => simp [check, Refuses]

/-- Finish policy evaluation after the ordered SDK gates. -/
def evaluate (policy : Policy) (input : Input) : Option Decision :=
  (select policy input).map fun
    | .failure => .failure
    | .needMore => .needMore
    | .outsideScope => .continue
    | .available bytes => if check policy bytes then .refuse else .continue

/-- Refusal requires both a selected region and its exact scan predicate. -/
def RefusalContract (policy : Policy) : Prop :=
  ∀ input, evaluate policy input = some .refuse ↔
    ∃ bytes, select policy input = some (.available bytes) ∧ Refuses policy bytes

/-- Exhaust the gate and scanner outcomes to establish refusal. -/
theorem refusalExact (policy : Policy) : RefusalContract policy := by
  intro input
  cases observed : select policy input with
  | none => simp [evaluate, observed]
  | some state =>
    cases state <;> simp [evaluate, observed, ← checkExact]

/-- A selected region continues exactly when the predicate misses. -/
def ContinuationContract (policy : Policy) : Prop :=
  ∀ input bytes, select policy input = some (.available bytes) →
    (evaluate policy input = some .continue ↔ ¬ Refuses policy bytes)

/-- The decision is exhaustive for a selected, readable region. -/
theorem continuationExact (policy : Policy) : ContinuationContract policy := by
  intro input bytes selected
  simp [evaluate, selected, ← checkExact]

/-- An out-of-scope guard continues at its route gate.
    A completeness-first guard reaches that gate only after a complete input. -/
def OutsideScopeContract (policy : Policy) : Prop :=
  ∀ input count, input.headers = .ready count →
    (completesBeforeRoute policy = false ∨ input.complete = true) →
    selectRoute policy input.head = some false →
    evaluate policy input = some .continue

/-- An out-of-scope request bypasses the final scan. -/
theorem outsideScope (policy : Policy) : OutsideScopeContract policy := by
  intro input count ready reachesRoute outside
  rcases reachesRoute with before | complete
  · simp [evaluate, select, ready, before, outside]
  · simp [evaluate, select, ready, complete, outside]

/-- A matching route waits for completion before consulting the scanner. -/
def IncompleteContract (policy : Policy) : Prop :=
  ∀ input count, input.headers = .ready count → input.complete = false →
    selectRoute policy input.head = some true →
    evaluate policy input = some .needMore

/-- An incomplete in-scope request cannot be refused by the final scan. -/
theorem incompleteWaits (policy : Policy) : IncompleteContract policy := by
  intro input count ready incomplete routed
  cases timing : completesBeforeRoute policy <;> simp [evaluate, select, ready, incomplete, routed, timing]

/-- A completeness-first guard waits before any route classification. -/
theorem completenessFirstWaits (policy : Policy) (input : Input) (count : Nat)
    (ready : input.headers = .ready count) (incomplete : input.complete = false)
    (first : completesBeforeRoute policy = true) : evaluate policy input = some .needMore := by
  simp [evaluate, select, ready, incomplete, first]

/-- No SDK observation produces an edit decision. -/
def NoEdits (policy : Policy) : Prop :=
  ∀ input, evaluate policy input ≠ some .edit

/-- The policy is read-only at the decision boundary. -/
theorem neverEdits (policy : Policy) : NoEdits policy := by
  intro input
  cases observed : select policy input with
  | none => simp [evaluate, observed]
  | some state =>
    cases state <;> simp [evaluate, observed]
    split <;> simp

end EdenEarlyScan
