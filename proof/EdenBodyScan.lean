prelude
import EdenTargetScan

/-! Policy model for guards that select a route before waiting for an original body.
    The SDK supplies the observed header, range and byte-read results. -/

namespace EdenBodyScan

open EdenRequestReadiness
open EdenTargetScan (Policy Decision contains containsExact target)

/-- How the guard compares bytes when checking a signature. -/
inductive Comparison where
  | exact
  | ignoreAsciiCase

/-- The readiness outcomes supplied by a range or byte observation. -/
inductive Availability (α : Type) where
  | unavailable
  | pending
  | ready (value : α)

/-- SDK observations in the order used by the guard. The byte observation is
    for the selected original body range and can return an SDK error. -/
structure Input where
  headers : Headers
  head : List Nat
  complete : Bool
  range : Availability Unit
  bytes : Except Unit (Availability (List Nat))

/-- ASCII lowercase folding preserves all byte values outside the capital range. -/
def lowerAscii (byte : Nat) : Nat :=
  if 65 ≤ byte && byte ≤ 90 then byte + 32 else byte

/-- Apply the comparison's per-byte normalization without changing positions. -/
def normalized (comparison : Comparison) (bytes : List Nat) : List Nat :=
  match comparison with
  | .exact => bytes
  | .ignoreAsciiCase => bytes.map lowerAscii

/-- Normalization preserves the extent used in the Rust loop bounds. -/
theorem normalizedLength (comparison : Comparison) (bytes : List Nat) :
    (normalized comparison bytes).length = bytes.length := by
  cases comparison <;> simp [normalized]

/-- Normalize both sides of an individual comparison before checking windows. -/
def containsSignature (comparison : Comparison) (body signature : List Nat) : Bool :=
  contains (normalized comparison body) (normalized comparison signature)

/-- A signature match uses an entire nonempty window within the borrowed body. -/
def BoundedSignature (comparison : Comparison) (body signature : List Nat) : Prop :=
  signature ≠ [] ∧
    ∃ offset, offset + signature.length ≤ body.length ∧
      (normalized comparison signature).isPrefixOf
        ((normalized comparison body).drop offset) = true

/-- Both Rust comparison variants search exactly their bounded signature windows. -/
theorem containsSignatureExact (comparison : Comparison) (body signature : List Nat) :
    containsSignature comparison body signature = true ↔ BoundedSignature comparison body signature := by
  unfold containsSignature BoundedSignature
  rw [containsExact, normalizedLength, normalizedLength]
  have nonempty : normalized comparison signature ≠ [] ↔ signature ≠ [] := by
    cases comparison <;> cases signature <;> simp [normalized]
  rw [nonempty]

/-- The policy considers only targets with its declared route prefix. -/
def inScope (policy : Policy) (bytes : List Nat) : Bool :=
  policy.route.isPrefixOf bytes

/-- The guard either returns immediately or checks the available body bytes. -/
inductive ScanInput where
  | failure
  | needMore
  | outsideScope
  | body (bytes : List Nat)

/-- Read the original body observation after the guard's earlier gates permit it. -/
def readBody (input : Input) : ScanInput :=
  match input.range with
  | .unavailable => .failure
  | .pending => .needMore
  | .ready _ =>
    match input.bytes with
    | .error _ | .ok .unavailable => .failure
    | .ok .pending => .needMore
    | .ok (.ready body) => .body body

/-- Resolve the SDK gates in the same order as the scoped Rust evaluator. -/
def scanInput (policy : Policy) (input : Input) : Option ScanInput :=
  match input.headers with
  | .unavailable => some .failure
  | .pending => some .needMore
  | .ready _ =>
    (target input.head).map fun bytes =>
      if !inScope policy bytes then .outsideScope
      else if !input.complete then .needMore
      else readBody input

/-- Finish the evaluator with the bounded body scan on the selected branch. -/
def evaluate (comparison : Comparison) (policy : Policy) (input : Input) : Option Decision :=
  (scanInput policy input).map fun
    | .failure => .failure
    | .needMore => .needMore
    | .outsideScope => .continue
    | .body body =>
      if policy.signatures.any (containsSignature comparison body) then .refuse else .continue

/-- A body enters the scan exactly when the target and every SDK gate permit it. -/
def Scannable (policy : Policy) (input : Input) (body : List Nat) : Prop :=
  (∃ count, input.headers = .ready count) ∧
  (∃ bytes, target input.head = some bytes ∧ inScope policy bytes = true) ∧
  input.complete = true ∧ input.range = .ready () ∧ input.bytes = .ok (.ready body)

/-- Check the ordered SDK predicates required to obtain the scanner input. -/
theorem scanInputExact (policy : Policy) (input : Input) (body : List Nat) :
    scanInput policy input = some (.body body) ↔ Scannable policy input body := by
  cases input with
  | mk headers head complete range observation =>
    cases headers with
    | unavailable => simp [scanInput, Scannable]
    | pending => simp [scanInput, Scannable]
    | ready count =>
      cases parsed : target head with
      | none => simp [scanInput, Scannable, parsed]
      | some bytes =>
        cases withinRoute : inScope policy bytes <;> cases complete <;> cases range <;>
          cases observation <;> simp [scanInput, readBody, Scannable, parsed, withinRoute]
        next result => cases result <;> simp

/-- A configured signature has a complete match within the body. -/
def Matches (comparison : Comparison) (policy : Policy) (body : List Nat) : Prop :=
  ∃ signature, signature ∈ policy.signatures ∧ BoundedSignature comparison body signature

/-- The disjunction over the signatures implements the bounded match predicate. -/
theorem matchesExact (comparison : Comparison) (policy : Policy) (body : List Nat) :
    policy.signatures.any (containsSignature comparison body) = true ↔
      Matches comparison policy body := by
  rw [List.any_eq_true]
  constructor
  · rintro ⟨signature, member, found⟩
    exact ⟨signature, member, (containsSignatureExact comparison body signature).mp found⟩
  · rintro ⟨signature, member, found⟩
    exact ⟨signature, member, (containsSignatureExact comparison body signature).mpr found⟩

/-- Refusal is exactly a scoped, available body with a matching bounded signature. -/
def RefusalContract (comparison : Comparison) : Prop :=
  ∀ (policy : Policy) (input : Input),
    evaluate comparison policy input = some .refuse ↔
      ∃ body, Scannable policy input body ∧ Matches comparison policy body

/-- The guard refuses if and only if the scoped body satisfies the policy. -/
theorem refusalExact (comparison : Comparison) : RefusalContract comparison := by
  intro policy input
  constructor
  · intro refused
    cases flow : scanInput policy input with
    | none => simp [evaluate, flow] at refused
    | some result =>
      cases result with
      | failure => simp [evaluate, flow] at refused
      | needMore => simp [evaluate, flow] at refused
      | outsideScope => simp [evaluate, flow] at refused
      | body body =>
        simp only [evaluate, flow, Option.map_some, Option.some.injEq] at refused
        split at refused
        next matched =>
          exact ⟨body, (scanInputExact policy input body).mp flow,
            (matchesExact comparison policy body).mp matched⟩
        next _ => cases refused
  · rintro ⟨body, available, found⟩
    simp only [evaluate, (scanInputExact policy input body).mpr available, Option.map_some,
      Option.some.injEq]
    exact ite_eq_left ((matchesExact comparison policy body).mpr found)

/-- With a body selected, absence of a signature match is equivalent to continuing. -/
def ContinuationContract (comparison : Comparison) : Prop :=
  ∀ (policy : Policy) (input : Input) (body : List Nat), Scannable policy input body →
    (evaluate comparison policy input = some .continue ↔ ¬ Matches comparison policy body)

/-- A ready body inside the route continues exactly on a signature miss. -/
theorem continuationExact (comparison : Comparison) : ContinuationContract comparison := by
  intro policy input body available
  simp only [evaluate, (scanInputExact policy input body).mpr available, Option.map_some,
    Option.some.injEq]
  rw [← matchesExact]
  split
  next matched =>
    exact ⟨(fun h => nomatch h), fun h => (h matched).elim⟩
  next missing => exact ⟨fun _ => missing, fun _ => rfl⟩

/-- With ready headers and a parsed target outside the route, continue immediately. -/
def OutsideScopeContract (comparison : Comparison) : Prop :=
  ∀ (policy : Policy) (input : Input) (count : Nat) (bytes : List Nat),
    input.headers = .ready count → target input.head = some bytes → inScope policy bytes = false →
      evaluate comparison policy input = some .continue

/-- A request outside the route bypasses the body-dependent checks. -/
theorem outsideScope (comparison : Comparison) : OutsideScopeContract comparison := by
  intro policy input count bytes headers parsed route
  simp [evaluate, scanInput, headers, parsed, route]

/-- Within scope, an incomplete message waits before the body observations. -/
def IncompleteContract (comparison : Comparison) : Prop :=
  ∀ (policy : Policy) (input : Input) (count : Nat) (bytes : List Nat),
    input.headers = .ready count → target input.head = some bytes → inScope policy bytes = true →
      input.complete = false → evaluate comparison policy input = some .needMore

/-- The evaluator waits within scope until the message is complete. -/
theorem incompleteWaits (comparison : Comparison) : IncompleteContract comparison := by
  intro policy input count bytes headers parsed route complete
  simp [evaluate, scanInput, headers, parsed, route, complete]

/-- No SDK observation produces an edit decision. -/
def NoEdits (comparison : Comparison) : Prop :=
  ∀ (policy : Policy) (input : Input), evaluate comparison policy input ≠ some .edit

/-- No branch of the evaluator asks the host to edit the request. -/
theorem neverEdits (comparison : Comparison) : NoEdits comparison := by
  intro policy input
  unfold evaluate
  cases scanInput policy input with
  | none => exact fun h => nomatch h
  | some candidate =>
    cases candidate with
    | failure => intro equal; cases Option.some.inj equal
    | needMore => intro equal; cases Option.some.inj equal
    | outsideScope => intro equal; cases Option.some.inj equal
    | body bytes =>
      intro equal
      have decisionEq := Option.some.inj equal
      change (if policy.signatures.any (containsSignature comparison bytes) then
        Decision.refuse else .continue) = .edit at decisionEq
      split at decisionEq <;> cases decisionEq

end EdenBodyScan
