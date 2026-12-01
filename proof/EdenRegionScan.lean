prelude
import EdenHeaderScan

/-! Original-region contracts for complete-message signature policies. -/

namespace EdenRegionScan

open EdenTargetScan (Decision)
open EdenBodyScan (Input BoundedSignature containsSignature containsSignatureExact)
open EdenCompleteScan (Available completeBody completeBodyExact path target)
open EdenHeaderScan (equalFolded method lookup headers)

/-- Each rule carries only the policy bytes used by its source evaluator. -/
inductive Policy where
  | cookieRegions (routes signatures : List (List Nat)) (name : List Nat)
  | methodAndFields (route verb required excluded : List Nat)
  | bodyOnly (route : List Nat) (signatures : List (List Nat))

/-- Use independent original slices for every configured signature check. -/
def check (policy : Policy) (arrived body : List Nat) : Bool :=
  let bytes := target arrived
  match policy with
  | .cookieRegions routes signatures name =>
    let cookie := (lookup name (headers arrived)).getD []
    routes.any (fun route => route.isPrefixOf bytes) &&
      signatures.any (fun signature =>
        containsSignature .ignoreAsciiCase bytes signature ||
        containsSignature .ignoreAsciiCase body signature ||
        containsSignature .ignoreAsciiCase cookie signature)
  | .methodAndFields route verb required excluded =>
    (path bytes == route) && equalFolded (method arrived) verb &&
      containsSignature .ignoreAsciiCase body required &&
      !containsSignature .ignoreAsciiCase body excluded
  | .bodyOnly route signatures =>
    route.isPrefixOf bytes && signatures.any (containsSignature .ignoreAsciiCase body)

/-- A firing selector and a whole bounded match in the explicitly allowed regions. -/
def Refuses (policy : Policy) (arrived body : List Nat) : Prop :=
  let bytes := target arrived
  match policy with
  | .cookieRegions routes signatures name =>
    let cookie := (lookup name (headers arrived)).getD []
    (∃ route, route ∈ routes ∧ route <+: bytes) ∧
      ∃ signature, signature ∈ signatures ∧
        ((BoundedSignature .ignoreAsciiCase bytes signature ∨
          BoundedSignature .ignoreAsciiCase body signature) ∨
          BoundedSignature .ignoreAsciiCase cookie signature)
  | .methodAndFields route verb required excluded =>
    path bytes = route ∧ equalFolded (method arrived) verb = true ∧
      BoundedSignature .ignoreAsciiCase body required ∧
      ¬ BoundedSignature .ignoreAsciiCase body excluded
  | .bodyOnly route signatures =>
    route <+: bytes ∧ ∃ signature, signature ∈ signatures ∧
      BoundedSignature .ignoreAsciiCase body signature

/-- The executable policy tests are equivalent to their bounded region predicates. -/
theorem checkExact (policy : Policy) (arrived body : List Nat) :
    check policy arrived body = true ↔ Refuses policy arrived body := by
  cases policy <;> simp [check, Refuses, ← containsSignatureExact, and_assoc]

/-- Apply the policy only after the complete original body becomes available. -/
def evaluate (policy : Policy) (input : Input) : Decision :=
  match completeBody input with
  | .failure => .failure
  | .needMore => .needMore
  | .outsideScope => .continue
  | .body body => if check policy input.head body then .refuse else .continue

/-- Refusal requires the original body and a complete match in the declared regions. -/
def RefusalContract (policy : Policy) : Prop :=
  ∀ input, evaluate policy input = .refuse ↔
    ∃ body, Available input body ∧ Refuses policy input.head body

/-- Refusal corresponds exactly to the SDK observations and region predicate. -/
theorem refusalExact (policy : Policy) : RefusalContract policy := by
  intro input
  cases observed : completeBody input <;>
    simp [evaluate, observed, ← completeBodyExact, ← checkExact]

/-- For an available body, continuation is equivalent to a policy miss. -/
def ContinuationContract (policy : Policy) : Prop :=
  ∀ input body, Available input body →
    (evaluate policy input = .continue ↔ ¬ Refuses policy input.head body)

/-- A ready request continues exactly when it misses the region predicate. -/
theorem continuationExact (policy : Policy) : ContinuationContract policy := by
  intro input body ready
  simp [evaluate, (completeBodyExact input body).mpr ready, ← checkExact]

/-- Policy evaluation waits for completeness after the header gate. -/
def IncompleteContract (policy : Policy) : Prop :=
  ∀ input count, input.headers = .ready count → input.complete = false →
    evaluate policy input = .needMore

/-- The host receives NeedMore when headers are ready but the message is incomplete. -/
theorem incompleteWaits (policy : Policy) : IncompleteContract policy := by
  intro input count ready incomplete
  simp [evaluate, completeBody, ready, incomplete]

/-- No qualifying observation causes an edit decision. -/
def NoEdits (policy : Policy) : Prop :=
  ∀ input, evaluate policy input ≠ .edit

/-- The evaluator never requests an edit to the original message. -/
theorem neverEdits (policy : Policy) : NoEdits policy := by
  intro input
  cases observed : completeBody input <;> simp [evaluate, observed]
  split <;> simp

end EdenRegionScan
