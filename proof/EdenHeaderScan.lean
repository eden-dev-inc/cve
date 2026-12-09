prelude
import EdenCompleteScan

/-! Scoped method and header policies on the SDK's original header and body
    observations. Names, values, method lists and signature literals are inputs. -/

namespace EdenHeaderScan

open EdenTargetScan (Decision)
open EdenBodyScan (Input normalized containsSignature containsSignatureExact OriginalRange originalInput)
open EdenCompleteScan (Available completeBody completeBodyExact Scope Scoped scopeExact inScope target
  originalAvailableAnd)

/-- Case-insensitive byte equality, including equal length. -/
def equalFolded (left right : List Nat) : Bool :=
  normalized .ignoreAsciiCase left == normalized .ignoreAsciiCase right

/-- Select the method bytes from the first request line. -/
def method (head : List Nat) : List Nat :=
  (head.takeWhile (· != 13)).takeWhile (· != 32)

/-- Select the header slice after the request line's clamped delimiter. -/
def headers (head : List Nat) : List Nat :=
  (head.dropWhile (· != 13)).drop 2

/-- Select the bytes following the first query separator, or the empty slice. -/
def query (bytes : List Nat) : List Nat :=
  (bytes.dropWhile (· != 63)).drop 1

/-- Return the suffix after the first line delimiter, or the empty suffix. -/
def nextLine : List Nat → List Nat
  | first :: next@(second :: tail) =>
      if first == 13 && second == 10 then tail else nextLine next
  | _ => []

/-- Advancing from a nonempty suffix always consumes at least one byte. -/
theorem nextLineShorter (bytes : List Nat) (nonempty : bytes ≠ []) :
    (nextLine bytes).length < bytes.length := by
  induction bytes with
  | nil => exact (nonempty rfl).elim
  | cons first rest previously =>
    cases rest with
    | nil => simp [nextLine]
    | cons second tail =>
      rw [nextLine]
      split
      · exact Nat.lt_trans (Nat.lt_succ_self _) (Nat.lt_succ_self _)
      · exact Nat.lt_trans (previously (List.cons_ne_nil _ _)) (Nat.lt_succ_self _)

/-- The helper starts a value after its optional colon and leading spaces or tabs. -/
def headerValue (tail : List Nat) : List Nat :=
  let value := if tail.head? == some 58 then tail.drop 1 else tail
  (value.dropWhile (fun byte => byte == 32 || byte == 9)).takeWhile (· != 13)

/-- Taking and dropping a prefix divides the original length at one offset. -/
private theorem takeDropWhileLength (bytes : List Nat) (predicate : Nat → Bool) :
    (bytes.takeWhile predicate).length + (bytes.dropWhile predicate).length = bytes.length := by
  rw [← List.length_append, List.takeWhile_append_dropWhile]

/-- A value stays inside the suffix the SDK supplied. -/
theorem headerValueBound (tail : List Nat) :
    (headerValue tail).length ≤ tail.length := by
  let value := if tail.head? == some 58 then tail.drop 1 else tail
  let text := value.dropWhile (fun byte => byte == 32 || byte == 9)
  have dropped := takeDropWhileLength value (fun byte => byte == 32 || byte == 9)
  have taken := takeDropWhileLength text (· != 13)
  have valueBound : value.length ≤ tail.length := by
    unfold value
    split <;> simp
  change (text.takeWhile (· != 13)).length ≤ tail.length
  change _ + text.length = _ at dropped
  omega

/-- Test the first candidate name, then continue after its line delimiter. -/
def lookupFrom (name : List Nat) : Nat → List Nat → Option (List Nat)
  | 0, _ => none
  | fuel + 1, bytes =>
    if bytes.isEmpty then none else
      let key := bytes.takeWhile (fun byte => byte != 58 && byte != 13)
      let tail := bytes.drop key.length
      if equalFolded key name then some (headerValue tail)
      else lookupFrom name fuel (nextLine tail)

/-- The scan advances within the borrowed header slice. Its length bounds the loop. -/
def lookup (name bytes : List Nat) : Option (List Nat) :=
  lookupFrom name bytes.length bytes

/-- A successful lookup returns a value bounded by the original header slice. -/
theorem lookupFromBound (name : List Nat) (fuel : Nat) (bytes value : List Nat)
    (found : lookupFrom name fuel bytes = some value) : value.length ≤ bytes.length := by
  induction fuel generalizing bytes with
  | zero => cases found
  | succ fuel ih =>
    unfold lookupFrom at found
    split at found
    next _ => cases found
    next _ =>
      let key := bytes.takeWhile (fun byte => byte != 58 && byte != 13)
      let tail := bytes.drop key.length
      change (if equalFolded key name then some (headerValue tail)
        else lookupFrom name fuel (nextLine tail)) = some value at found
      have tailBound : tail.length ≤ bytes.length := by simp [tail]
      split at found
      next _ =>
        cases found
        exact Nat.le_trans (headerValueBound tail) tailBound
      next _ =>
        have nextBound : (nextLine tail).length ≤ tail.length := by
          by_cases empty : tail = []
          · simp [empty, nextLine]
          · exact Nat.le_of_lt (nextLineShorter tail empty)
        exact Nat.le_trans (ih _ found) (Nat.le_trans nextBound tailBound)

/-- The source guard's finite lookup supplies only bounded values. -/
theorem lookupBound (name bytes value : List Nat) (found : lookup name bytes = some value) :
    value.length ≤ bytes.length :=
  lookupFromBound name bytes.length bytes value found

/-- Extra scan fuel leaves the result unchanged once the entire borrowed
    header slice fits within both budgets. -/
theorem lookupFuelSufficient (name : List Nat) (first : Nat) (bytes : List Nat) (second : Nat)
    (firstBound : bytes.length ≤ first) (secondBound : bytes.length ≤ second) :
    lookupFrom name first bytes = lookupFrom name second bytes := by
  induction first generalizing bytes second with
  | zero =>
    have empty : bytes = [] := List.length_eq_zero_iff.mp (Nat.eq_zero_of_le_zero firstBound)
    subst bytes
    cases second <;> rfl
  | succ fuel ih =>
    cases second with
    | zero =>
      have empty : bytes = [] := List.length_eq_zero_iff.mp (Nat.eq_zero_of_le_zero secondBound)
      subst bytes
      rfl
    | succ second =>
      by_cases empty : bytes = []
      · subst bytes
        rfl
      · let key := bytes.takeWhile (fun byte => byte != 58 && byte != 13)
        let tail := bytes.drop key.length
        have shorter : (nextLine tail).length < bytes.length := by
          by_cases consumed : tail = []
          · cases bytes with
            | nil => exact (empty rfl).elim
            | cons first rest => simp [consumed, nextLine]
          · exact Nat.lt_of_lt_of_le (nextLineShorter tail consumed) (by simp [tail])
        have same := ih (nextLine tail) second
          (Nat.le_of_lt_succ (Nat.lt_of_lt_of_le shorter firstBound))
          (Nat.le_of_lt_succ (Nat.lt_of_lt_of_le shorter secondBound))
        simp only [lookupFrom]
        rw [same]

/-- Two header value comparisons used by the length-limiting guards. -/
inductive ValueCheck where
  | trimAndEqual
  | prefix

/-- Remove trailing spaces, horizontal tabs and carriage returns. -/
def trimTrailing (value : List Nat) : List Nat :=
  (value.reverse.dropWhile (fun byte => byte == 32 || byte == 9 || byte == 13)).reverse

/-- Check the whole trimmed value or its configured prefix. -/
def valueMatches (check : ValueCheck) (expected value : List Nat) : Bool :=
  match check with
  | .trimAndEqual => equalFolded (trimTrailing value) expected
  | .prefix =>
    (normalized .ignoreAsciiCase expected).isPrefixOf (normalized .ignoreAsciiCase value)

/-- The method, query and header conditions used by the reviewed guards. -/
inductive Rule where
  | prefixMethodMissing
  | prefixQueryMissing
  | prefixSignaturesOrMethodMissing
  | alternativeRouteMissing
  | targetMarkerMethodMissing
  | oversizedEqualValue
  | oversizedPrefixValue

/-- Rule parameters from the reviewed source, including the size limit where used. -/
structure Policy where
  selector : EdenCompleteScan.Policy
  methods : List (List Nat)
  header : List Nat
  expected : List Nat
  maxBodyBytes : Nat

/-- Apply the source conditions once the SDK has provided the original body. -/
def checkRule (rule : Rule) (policy : Policy) (head body : List Nat) : Bool :=
  let bytes := target head
  let methodMatch := policy.methods.any (equalFolded (method head))
  let header := lookup policy.header (headers head)
  let absent := header.isNone
  let routeActive := inScope .prefix policy.selector bytes body
  match rule with
  | .prefixMethodMissing => routeActive && methodMatch && absent
  | .prefixQueryMissing =>
    routeActive && containsSignature .ignoreAsciiCase (query bytes) policy.selector.marker && absent
  | .prefixSignaturesOrMethodMissing =>
    routeActive && (policy.selector.signatures.any (fun signature =>
      containsSignature .ignoreAsciiCase bytes signature ||
        containsSignature .ignoreAsciiCase body signature) || (methodMatch && absent))
  | .alternativeRouteMissing => inScope .prefixOrTargetMarker policy.selector bytes body && absent
  | .targetMarkerMethodMissing =>
    inScope .targetMarker policy.selector bytes body && methodMatch && absent
  | .oversizedEqualValue =>
    (header.map (valueMatches .trimAndEqual policy.expected)).getD false &&
      decide (body.length > policy.maxBodyBytes)
  | .oversizedPrefixValue =>
    (header.map (valueMatches .prefix policy.expected)).getD false &&
      decide (body.length > policy.maxBodyBytes)

/-- The conditions distinguishing refused requests for each reviewed rule. -/
def Refuses (rule : Rule) (policy : Policy) (head body : List Nat) : Prop :=
  let bytes := target head
  let methodMatch := ∃ choice, choice ∈ policy.methods ∧ equalFolded (method head) choice = true
  let header := lookup policy.header (headers head)
  let absent := header = none
  let routeActive := Scoped .prefix policy.selector bytes body
  match rule with
  | .prefixMethodMissing => routeActive ∧ methodMatch ∧ absent
  | .prefixQueryMissing =>
    routeActive ∧ EdenBodyScan.BoundedSignature .ignoreAsciiCase (query bytes) policy.selector.marker ∧ absent
  | .prefixSignaturesOrMethodMissing =>
    routeActive ∧ (EdenCompleteScan.Match policy.selector bytes body ∨ (methodMatch ∧ absent))
  | .alternativeRouteMissing => Scoped .prefixOrTargetMarker policy.selector bytes body ∧ absent
  | .targetMarkerMethodMissing =>
    Scoped .targetMarker policy.selector bytes body ∧ methodMatch ∧ absent
  | .oversizedEqualValue =>
    ∃ value, header = some value ∧ valueMatches .trimAndEqual policy.expected value = true ∧
      policy.maxBodyBytes < body.length
  | .oversizedPrefixValue =>
    ∃ value, header = some value ∧ valueMatches .prefix policy.expected value = true ∧
      policy.maxBodyBytes < body.length

/-- The executable header, target and body checks implement the rule predicate. -/
theorem ruleExact (rule : Rule) (policy : Policy) (head body : List Nat) :
    checkRule rule policy head body = true ↔ Refuses rule policy head body := by
  cases rule <;> simp [checkRule, Refuses, scopeExact,
    containsSignatureExact, EdenCompleteScan.Match, and_assoc]
  case oversizedEqualValue =>
    cases lookup policy.header (headers head) <;> simp
  case oversizedPrefixValue =>
    cases lookup policy.header (headers head) <;> simp

/-- Enforce the completion and original-body gates before checking header policy. -/
def evaluate (rule : Rule) (policy : Policy) (input : Input) : Decision :=
  match completeBody input with
  | .failure => .failure
  | .needMore => .needMore
  | .outsideScope => .continue
  | .body body => if checkRule rule policy input.head body then .refuse else .continue

/-- Refusal requires an available original body and the selected source rule. -/
def RefusalContract (rule : Rule) : Prop :=
  ∀ (policy : Policy) (input : Input), evaluate rule policy input = .refuse ↔
    ∃ body, Available input body ∧ Refuses rule policy input.head body

/-- The guard refuses exactly when the SDK gates and policy condition hold. -/
theorem refusalExact (rule : Rule) : RefusalContract rule := by
  intro policy input
  constructor
  · intro refused
    cases observed : completeBody input with
    | failure => simp [evaluate, observed] at refused
    | needMore => simp [evaluate, observed] at refused
    | outsideScope => simp [evaluate, observed] at refused
    | body body =>
      simp only [evaluate, observed] at refused
      split at refused
      next matched =>
        exact ⟨body, (completeBodyExact input body).mp observed, (ruleExact _ _ _ _).mp matched⟩
      next _ => cases refused
  · rintro ⟨body, available, matched⟩
    simp only [evaluate, (completeBodyExact input body).mpr available]
    exact ite_eq_left ((ruleExact _ _ _ _).mpr matched)

/-- A header rule refuses only on a complete input with a valid and fully
    arrived body range and an exact match on the original head and body. -/
def OriginalFrameRefusal (rule : Rule) : Prop :=
  ∀ (policy : Policy) (headers : EdenRequestReadiness.Headers) (arrived : List Nat) (complete : Bool)
      (extent : UInt32) (range : OriginalRange),
    evaluate rule policy (originalInput headers arrived complete extent range) = .refuse ↔
      (∃ count, headers = .ready count) ∧ complete = true ∧ range.Valid extent ∧
        range.stop.toNat ≤ arrived.length ∧ Refuses rule policy arrived (range.slice arrived)

/-- Compose the header rule with the SDK's exact original slice. -/
theorem originalFrameRefusalExact (rule : Rule) : OriginalFrameRefusal rule := by
  intro policy observations arrived complete extent range
  rw [refusalExact]
  exact originalAvailableAnd observations arrived complete extent range (Refuses rule policy arrived)

/-- A request with an available body continues exactly on a policy miss. -/
def ContinuationContract (rule : Rule) : Prop :=
  ∀ (policy : Policy) (input : Input) (body : List Nat), Available input body →
    (evaluate rule policy input = .continue ↔ ¬ Refuses rule policy input.head body)

/-- The continuation outcome is the complement of refusal within the ready branch. -/
theorem continuationExact (rule : Rule) : ContinuationContract rule := by
  intro policy input body available
  simp only [evaluate, (completeBodyExact input body).mpr available]
  split
  next matched => exact ⟨(fun h => nomatch h), fun h => (h ((ruleExact _ _ _ _).mp matched)).elim⟩
  next missing => exact ⟨fun _ found => missing ((ruleExact _ _ _ _).mpr found), fun _ => rfl⟩

/-- A ready header observation with incomplete input waits before policy. -/
def IncompleteContract (rule : Rule) : Prop :=
  ∀ (policy : Policy) (input : Input) (count : Nat),
    input.headers = .ready count → input.complete = false → evaluate rule policy input = .needMore

/-- Completion is required before inspecting any header policy condition. -/
theorem incompleteWaits (rule : Rule) : IncompleteContract rule := by
  intro policy input count headersReady incomplete
  simp [evaluate, completeBody, headersReady, incomplete]

/-- The guard never requests an edit to the message. -/
def NoEdits (rule : Rule) : Prop :=
  ∀ (policy : Policy) (input : Input), evaluate rule policy input ≠ .edit

/-- No policy or observation chooses the edit decision. -/
theorem neverEdits (rule : Rule) : NoEdits rule := by
  intro policy input
  unfold evaluate
  cases completeBody input with
  | failure => intro impossible; cases impossible
  | needMore => intro impossible; cases impossible
  | outsideScope => intro impossible; cases impossible
  | body body =>
    intro impossible
    change (if checkRule rule policy input.head body then Decision.refuse else .continue) = .edit at impossible
    split at impossible <;> cases impossible

end EdenHeaderScan
