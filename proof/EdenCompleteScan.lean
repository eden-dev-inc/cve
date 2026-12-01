prelude
import EdenBodyScan

/-! Decision model for guards that wait for the original body observation
    before applying route scope and scanning the target and body. -/

namespace EdenCompleteScan

open EdenRequestReadiness (Headers)
open EdenTargetScan (Decision)
open EdenBodyScan (Input ScanInput BoundedSignature containsSignature containsSignatureExact
  readBody OriginalRange originalInput originalBytesReady)

/-- The selector shapes used before the case-insensitive signature checks. -/
inductive Scope where
  | prefix
  | pathSuffix
  | targetMarker
  | prefixOrTargetMarker
  | prefixAndBodyMarker

/-- Policy bytes provided by the reviewed Rust evaluator. The selector may
    use the route, an auxiliary marker, or both before scanning the signatures. -/
structure Policy where
  route : List Nat
  marker : List Nat
  signatures : List (List Nat)

/-- The suffix of the first request line after the method separator.
    The Rust clamped slice is empty if there is no separator. -/
def target (head : List Nat) : List Nat :=
  (EdenTargetScan.target head).getD []

/-- Strip the query and HTTP version delimiters for path-suffix selection. -/
def path (bytes : List Nat) : List Nat :=
  (bytes.takeWhile (· != 63)).takeWhile (· != 32)

/-- Check the selected route and any auxiliary marker in its declared region. -/
def inScope (scope : Scope) (policy : Policy) (bytes body : List Nat) : Bool :=
  match scope with
  | .prefix => policy.route.isPrefixOf bytes
  | .pathSuffix => policy.route.isSuffixOf (path bytes)
  | .targetMarker => containsSignature .ignoreAsciiCase bytes policy.marker
  | .prefixOrTargetMarker =>
      policy.route.isPrefixOf bytes || containsSignature .ignoreAsciiCase bytes policy.marker
  | .prefixAndBodyMarker =>
      policy.route.isPrefixOf bytes && containsSignature .ignoreAsciiCase body policy.marker

/-- Each selector refers to the declared route or a bounded match in the selected bytes. -/
def Scoped (scope : Scope) (policy : Policy) (bytes body : List Nat) : Prop :=
  match scope with
  | .prefix => policy.route <+: bytes
  | .pathSuffix => policy.route <:+ path bytes
  | .targetMarker => BoundedSignature .ignoreAsciiCase bytes policy.marker
  | .prefixOrTargetMarker =>
      policy.route <+: bytes ∨ BoundedSignature .ignoreAsciiCase bytes policy.marker
  | .prefixAndBodyMarker =>
      policy.route <+: bytes ∧ BoundedSignature .ignoreAsciiCase body policy.marker

/-- The executable scope checks implement the corresponding selector. -/
theorem scopeExact (scope : Scope) (policy : Policy) (bytes body : List Nat) :
    inScope scope policy bytes body = true ↔ Scoped scope policy bytes body := by
  cases scope <;> simp [inScope, Scoped, containsSignatureExact]

/-- Headers and completeness are resolved before the range or byte observation. -/
def completeBody (input : Input) : ScanInput :=
  match input.headers with
  | .unavailable => .failure
  | .pending => .needMore
  | .ready _ => if input.complete then readBody input else .needMore

/-- The complete original body is available from both SDK body observations. -/
def Available (input : Input) (body : List Nat) : Prop :=
  (∃ count, input.headers = .ready count) ∧ input.complete = true ∧
    input.range = .ready () ∧ input.bytes = .ok (.ready body)

/-- The selected bytes can reach policy evaluation exactly when all SDK gates succeed. -/
theorem completeBodyExact (input : Input) (body : List Nat) :
    completeBody input = .body body ↔ Available input body := by
  cases input with
  | mk headers head complete range observation =>
    cases headers <;> cases complete <;> cases range <;> cases observation <;>
      simp [completeBody, readBody, Available]
    next result => cases result <;> simp

/-- A complete input reaches its policy only with the SDK's exact original
    byte slice and the matching ready head observation. -/
theorem originalAvailableExact (headers : Headers) (arrived : List Nat) (complete : Bool)
    (extent : UInt32) (range : OriginalRange) (body : List Nat) :
    Available (originalInput headers arrived complete extent range) body ↔
      (∃ count, headers = .ready count) ∧ complete = true ∧ range.Valid extent ∧
        range.stop.toNat ≤ arrived.length ∧ range.slice arrived = body := by
  cases headers <;> simp [Available, originalInput, originalBytesReady]

/-- Move a policy predicate from the successful SDK observation to the exact
    original slice without changing its readiness or range conditions. -/
theorem originalAvailableAnd (headers : Headers) (arrived : List Nat) (complete : Bool)
    (extent : UInt32) (range : OriginalRange) (condition : List Nat → Prop) :
    (∃ body, Available (originalInput headers arrived complete extent range) body ∧ condition body) ↔
      (∃ count, headers = .ready count) ∧ complete = true ∧ range.Valid extent ∧
        range.stop.toNat ≤ arrived.length ∧ condition (range.slice arrived) := by
  constructor
  · rintro ⟨body, available, found⟩
    obtain ⟨ready, finished, valid, present, rfl⟩ :=
      (originalAvailableExact headers arrived complete extent range body).mp available
    exact ⟨ready, finished, valid, present, found⟩
  · rintro ⟨ready, finished, valid, present, found⟩
    exact ⟨range.slice arrived, (originalAvailableExact headers arrived complete extent range _).mpr
      ⟨ready, finished, valid, present, rfl⟩, found⟩

/-- A configured signature has a whole window in either the target or the body. -/
def Match (policy : Policy) (bytes body : List Nat) : Prop :=
  ∃ signature, signature ∈ policy.signatures ∧
    (BoundedSignature .ignoreAsciiCase bytes signature ∨
      BoundedSignature .ignoreAsciiCase body signature)

/-- Both regions use the same comparison and retain their independent bounds. -/
theorem matchExact (policy : Policy) (bytes body : List Nat) :
    policy.signatures.any (fun signature =>
      containsSignature .ignoreAsciiCase bytes signature ||
        containsSignature .ignoreAsciiCase body signature) = true ↔
      Match policy bytes body := by
  simp only [List.any_eq_true, Bool.or_eq_true, containsSignatureExact, Match]

/-- Apply the scoped signature checks once the original body is available. -/
def evaluate (scope : Scope) (policy : Policy) (input : Input) : Decision :=
  match completeBody input with
  | .failure => .failure
  | .needMore => .needMore
  | .outsideScope => .continue
  | .body body =>
    let bytes := target input.head
    if inScope scope policy bytes body && policy.signatures.any (fun signature =>
      containsSignature .ignoreAsciiCase bytes signature ||
        containsSignature .ignoreAsciiCase body signature) then .refuse else .continue

/-- Refusal requires the complete original body, a scoped request and a bounded match. -/
def RefusalContract (scope : Scope) : Prop :=
  ∀ (policy : Policy) (input : Input), evaluate scope policy input = .refuse ↔
    ∃ body, Available input body ∧ Scoped scope policy (target input.head) body ∧
      Match policy (target input.head) body

/-- The guard refuses exactly on the authorized selector and match condition. -/
theorem refusalExact (scope : Scope) : RefusalContract scope := by
  intro policy input
  constructor
  · intro refused
    cases observed : completeBody input with
    | failure => simp [evaluate, observed] at refused
    | needMore => simp [evaluate, observed] at refused
    | outsideScope => simp [evaluate, observed] at refused
    | body body =>
      simp only [evaluate, observed, Bool.and_eq_true_iff] at refused
      split at refused
      next both =>
        exact ⟨body, (completeBodyExact input body).mp observed, (scopeExact _ _ _ _).mp both.1,
          (matchExact _ _ _).mp both.2⟩
      next _ => cases refused
  · rintro ⟨body, available, selected, matched⟩
    simp only [evaluate, (completeBodyExact input body).mpr available, Bool.and_eq_true_iff]
    exact ite_eq_left ⟨(scopeExact _ _ _ _).mpr selected, (matchExact _ _ _).mpr matched⟩

/-- The complete-body policy uses only the target and the valid, fully
    arrived original body returned by the SDK. -/
def OriginalFrameRefusal (scope : Scope) : Prop :=
  ∀ (policy : Policy) (headers : Headers) (arrived : List Nat) (complete : Bool)
      (extent : UInt32) (range : OriginalRange),
    evaluate scope policy (originalInput headers arrived complete extent range) = .refuse ↔
      (∃ count, headers = .ready count) ∧ complete = true ∧ range.Valid extent ∧
        range.stop.toNat ≤ arrived.length ∧
        Scoped scope policy (target arrived) (range.slice arrived) ∧
        Match policy (target arrived) (range.slice arrived)

/-- Compose the complete-body selector and match with the SDK bounds. -/
theorem originalFrameRefusalExact (scope : Scope) : OriginalFrameRefusal scope := by
  intro policy headers arrived complete extent range
  rw [refusalExact]
  exact originalAvailableAnd headers arrived complete extent range
    (fun body => Scoped scope policy (target arrived) body ∧ Match policy (target arrived) body)

/-- An available body continues exactly when the scoped match condition fails. -/
def ContinuationContract (scope : Scope) : Prop :=
  ∀ (policy : Policy) (input : Input) (body : List Nat), Available input body →
    (evaluate scope policy input = .continue ↔
      ¬ (Scoped scope policy (target input.head) body ∧ Match policy (target input.head) body))

/-- The guard continues on every selector miss or signature miss with a ready body. -/
theorem continuationExact (scope : Scope) : ContinuationContract scope := by
  intro policy input body available
  have condition :
      (inScope scope policy (target input.head) body && policy.signatures.any (fun signature =>
        containsSignature .ignoreAsciiCase (target input.head) signature ||
          containsSignature .ignoreAsciiCase body signature)) = true ↔
        Scoped scope policy (target input.head) body ∧ Match policy (target input.head) body := by
    rw [Bool.and_eq_true_iff, scopeExact, matchExact]
  simp only [evaluate, (completeBodyExact input body).mpr available]
  split
  next found => exact ⟨(fun h => nomatch h), fun h => (h (condition.mp found)).elim⟩
  next missing => exact ⟨fun _ found => missing (condition.mpr found), fun _ => rfl⟩

/-- Incomplete input with ready headers always waits before applying scope. -/
def IncompleteContract (scope : Scope) : Prop :=
  ∀ (policy : Policy) (input : Input) (count : Nat),
    input.headers = .ready count → input.complete = false → evaluate scope policy input = .needMore

/-- Message completeness gates every selector. -/
theorem incompleteWaits (scope : Scope) : IncompleteContract scope := by
  intro policy input count headers incomplete
  simp [evaluate, completeBody, headers, incomplete]

/-- No SDK observation produces an edit decision. -/
def NoEdits (scope : Scope) : Prop :=
  ∀ (policy : Policy) (input : Input), evaluate scope policy input ≠ .edit

/-- The request remains free of guard-directed edits. -/
theorem neverEdits (scope : Scope) : NoEdits scope := by
  intro policy input
  unfold evaluate
  cases completeBody input with
  | failure => intro h; cases h
  | needMore => intro h; cases h
  | outsideScope => intro h; cases h
  | body body =>
    intro h
    change (if inScope scope policy (target input.head) body &&
      policy.signatures.any (fun sig => containsSignature .ignoreAsciiCase (target input.head) sig ||
        containsSignature .ignoreAsciiCase body sig) then Decision.refuse else .continue) = .edit at h
    split at h <;> cases h

end EdenCompleteScan
