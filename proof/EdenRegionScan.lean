prelude
import EdenHeaderScan

/-! Original-region contracts for complete-message signature policies. -/

namespace EdenRegionScan

open EdenTargetScan (Decision)
open EdenBodyScan (Input BoundedSignature containsSignature containsSignatureExact)
open EdenCompleteScan (Available completeBody completeBodyExact path target)
open EdenHeaderScan (equalFolded method lookup headers trimTrailing query)

/-- The route, method and target predicates that gate a separate signature scan. -/
inductive TargetScope where
  | prefix (route : List Nat)
  | markers (qualifiers : List (List Nat))
  | prefixedMarkers (route : List Nat) (qualifiers : List (List Nat))
  | methodAndMarker (verb marker : List Nat)
  | prefixAndQueryMarker (route marker : List Nat)

/-- The scope checks only the request-target and method bytes. -/
def selects (scope : TargetScope) (verb bytes : List Nat) : Bool :=
  match scope with
  | .prefix route => route.isPrefixOf bytes
  | .markers qualifiers => qualifiers.any (containsSignature .ignoreAsciiCase bytes)
  | .prefixedMarkers route qualifiers =>
    route.isPrefixOf bytes && qualifiers.any (containsSignature .ignoreAsciiCase bytes)
  | .methodAndMarker expected marker =>
    equalFolded verb expected && containsSignature .ignoreAsciiCase bytes marker
  | .prefixAndQueryMarker route marker =>
    route.isPrefixOf bytes && containsSignature .ignoreAsciiCase (bytes.dropWhile (· != 63)) marker

/-- Every selector marker occupies a complete window in the target bytes. -/
def Selected (scope : TargetScope) (verb bytes : List Nat) : Prop :=
  match scope with
  | .prefix route => route <+: bytes
  | .markers qualifiers =>
    ∃ qualifier, qualifier ∈ qualifiers ∧ BoundedSignature .ignoreAsciiCase bytes qualifier
  | .prefixedMarkers route qualifiers =>
    route <+: bytes ∧
      ∃ qualifier, qualifier ∈ qualifiers ∧ BoundedSignature .ignoreAsciiCase bytes qualifier
  | .methodAndMarker expected marker =>
    equalFolded verb expected = true ∧ BoundedSignature .ignoreAsciiCase bytes marker
  | .prefixAndQueryMarker route marker =>
    route <+: bytes ∧ BoundedSignature .ignoreAsciiCase (bytes.dropWhile (· != 63)) marker

/-- The selector is equivalent to its declared method, route and bounded-match conditions. -/
theorem selectsExact (scope : TargetScope) (verb bytes : List Nat) :
    selects scope verb bytes = true ↔ Selected scope verb bytes := by
  cases scope <;> simp [selects, Selected, containsSignatureExact]

/-- Each rule carries only the policy bytes used by its source evaluator. -/
inductive Policy where
  | cookieRegions (routes signatures : List (List Nat)) (name : List Nat)
  | methodAndFields (route verb required excluded : List Nat)
  | bodyOnly (route : List Nat) (signatures : List (List Nat))
  | bodySuffix (route : List Nat) (signatures : List (List Nat))
  | bodyMethod (route verb : List Nat) (signatures : List (List Nat))
  | pathAndBodyMarker (route marker : List Nat) (signatures : List (List Nat))
  | scopedTargetAndBody (scope : TargetScope) (signatures : List (List Nat))
  | headerValuePrefix (route name : List Nat) (signatures : List (List Nat))
  | headerValuePath (route name : List Nat) (signatures : List (List Nat))
  | headerMissingOrValue (route name expected : List Nat)
  | missingHeaders (route : List Nat) (excludedVerb : Option (List Nat)) (names : List (List Nat))
  | queryLimits (route : List Nat) (maxValue : Nat) (maxBody : Option Nat)
  | prefixAndBodyMarker (route marker : List Nat) (signatures : List (List Nat))
  | exactPathTargetAndBody (route : List Nat) (signatures : List (List Nat))
  | scopedTarget (scope : TargetScope) (signatures : List (List Nat))
  | scopedBody (scope : TargetScope) (signatures : List (List Nat))
  | queryAndFormLimits (route : List Nat) (limit : Nat)
  | bodyLimit (route : List Nat) (limit : Nat)
  | formLimit (route : List Nat) (limit : Nat)
  | headerPresence (route absent present : List Nat)
  | routeOnly (route : List Nat)
  | trimmedHeader (name expected : List Nat)

/-- Trim both ends using Rust's ASCII whitespace byte set. -/
def trimAscii (bytes : List Nat) : List Nat :=
  let space := fun byte => byte == 9 || byte == 10 || byte == 12 || byte == 13 || byte == 32
  (((bytes.dropWhile space).reverse).dropWhile space).reverse

/-- A parameter value comprises only the bytes after its first assignment delimiter. -/
def queryValue (segment : List Nat) : List Nat :=
  (segment.dropWhile (· != 61)).drop 1

/-- A selected value always fits within its original parameter segment. -/
theorem queryValueBound (segment : List Nat) : (queryValue segment).length ≤ segment.length := by
  have total : (segment.takeWhile (· != 61)).length +
      (segment.dropWhile (· != 61)).length = segment.length := by
    rw [← List.length_append, List.takeWhile_append_dropWhile]
  simp only [queryValue, List.length_drop]
  omega

/-- Split only on parameter separators before checking individual value lengths. -/
def exceedsQueryLimit (maxValue : Nat) (bytes : List Nat) : Bool :=
  (bytes.splitOn 38).any fun segment => decide ((queryValue segment).length > maxValue)

/-- Every length refusal has a witness in one original parameter segment. -/
theorem queryLimitExact (maxValue : Nat) (bytes : List Nat) :
    exceedsQueryLimit maxValue bytes = true ↔
      ∃ segment, segment ∈ bytes.splitOn 38 ∧ maxValue < (queryValue segment).length := by
  simp [exceedsQueryLimit, List.any_eq_true]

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
  | .bodySuffix route signatures =>
    route.isSuffixOf (bytes.takeWhile (· != 32)) && signatures.any (containsSignature .ignoreAsciiCase body)
  | .bodyMethod route verb signatures =>
    route.isPrefixOf bytes && equalFolded (method arrived) verb &&
      signatures.any (containsSignature .ignoreAsciiCase body)
  | .pathAndBodyMarker route marker signatures =>
    (path bytes == route) && containsSignature .ignoreAsciiCase body marker &&
      signatures.any (containsSignature .ignoreAsciiCase body)
  | .scopedTargetAndBody scope signatures =>
    selects scope (method arrived) bytes && signatures.any (fun signature =>
      containsSignature .ignoreAsciiCase bytes signature ||
      containsSignature .ignoreAsciiCase body signature)
  | .headerValuePrefix route name signatures =>
    let value := (lookup name (headers arrived)).getD []
    route.isPrefixOf (bytes.takeWhile (· != 32)) &&
      signatures.any (containsSignature .ignoreAsciiCase value)
  | .headerValuePath route name signatures =>
    let value := (lookup name (headers arrived)).getD []
    (path bytes == route) && signatures.any (containsSignature .ignoreAsciiCase value)
  | .headerMissingOrValue route name expected =>
    route.isPrefixOf (bytes.takeWhile (· != 63)) &&
      match lookup name (headers arrived) with
      | none => true
      | some value =>
        let trimmed := trimTrailing value
        trimmed.isEmpty || equalFolded trimmed expected
  | .missingHeaders route excludedVerb names =>
    route.isPrefixOf bytes &&
      !(excludedVerb.map (equalFolded (method arrived))).getD false &&
      names.all fun name => (lookup name (headers arrived)).isNone
  | .queryLimits route maxValue maxBody =>
    route.isPrefixOf (bytes.takeWhile (· != 63)) &&
      (exceedsQueryLimit maxValue (query bytes) ||
        (maxBody.map fun limit => decide (body.length > limit)).getD false)
  | .prefixAndBodyMarker route marker signatures =>
    route.isPrefixOf bytes && containsSignature .ignoreAsciiCase body marker &&
      signatures.any (containsSignature .ignoreAsciiCase body)
  | .exactPathTargetAndBody route signatures =>
    (path bytes == route) && signatures.any (fun signature =>
      containsSignature .ignoreAsciiCase bytes signature ||
      containsSignature .ignoreAsciiCase body signature)
  | .scopedTarget scope signatures =>
    selects scope (method arrived) bytes && signatures.any (containsSignature .ignoreAsciiCase bytes)
  | .scopedBody scope signatures =>
    selects scope (method arrived) bytes && signatures.any (containsSignature .ignoreAsciiCase body)
  | .queryAndFormLimits route limit =>
    route.isPrefixOf (bytes.takeWhile (· != 63)) &&
      (exceedsQueryLimit limit (query bytes) || exceedsQueryLimit limit body)
  | .bodyLimit route limit => route.isPrefixOf bytes && decide (limit < body.length)
  | .formLimit route limit => route.isPrefixOf bytes && exceedsQueryLimit limit body
  | .headerPresence route absent present =>
    route.isPrefixOf bytes && (lookup absent (headers arrived)).isNone &&
      (lookup present (headers arrived)).isSome
  | .routeOnly route => route.isPrefixOf bytes
  | .trimmedHeader name expected =>
    ((lookup name (headers arrived)).map fun value => equalFolded (trimAscii value) expected).getD false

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
  | .bodySuffix route signatures =>
    route <:+ bytes.takeWhile (· != 32) ∧ ∃ signature, signature ∈ signatures ∧
      BoundedSignature .ignoreAsciiCase body signature
  | .bodyMethod route verb signatures =>
    route <+: bytes ∧ equalFolded (method arrived) verb = true ∧
      ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase body signature
  | .pathAndBodyMarker route marker signatures =>
    path bytes = route ∧ BoundedSignature .ignoreAsciiCase body marker ∧
      ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase body signature
  | .scopedTargetAndBody scope signatures =>
    Selected scope (method arrived) bytes ∧ ∃ signature, signature ∈ signatures ∧
      (BoundedSignature .ignoreAsciiCase bytes signature ∨
        BoundedSignature .ignoreAsciiCase body signature)
  | .headerValuePrefix route name signatures =>
    let value := (lookup name (headers arrived)).getD []
    route <+: bytes.takeWhile (· != 32) ∧ ∃ signature, signature ∈ signatures ∧
      BoundedSignature .ignoreAsciiCase value signature
  | .headerValuePath route name signatures =>
    let value := (lookup name (headers arrived)).getD []
    path bytes = route ∧ ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase value signature
  | .headerMissingOrValue route name expected =>
    route <+: bytes.takeWhile (· != 63) ∧
      match lookup name (headers arrived) with
      | none => True
      | some value => trimTrailing value = [] ∨ equalFolded (trimTrailing value) expected = true
  | .missingHeaders route excludedVerb names =>
    route <+: bytes ∧
      (∀ verb, excludedVerb = some verb → equalFolded (method arrived) verb = false) ∧
      ∀ name ∈ names, lookup name (headers arrived) = none
  | .queryLimits route maxValue maxBody =>
    route <+: bytes.takeWhile (· != 63) ∧
      ((∃ segment, segment ∈ (query bytes).splitOn 38 ∧ maxValue < (queryValue segment).length) ∨
        (∃ limit, maxBody = some limit ∧ limit < body.length))
  | .prefixAndBodyMarker route marker signatures =>
    route <+: bytes ∧ BoundedSignature .ignoreAsciiCase body marker ∧
      ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase body signature
  | .exactPathTargetAndBody route signatures =>
    path bytes = route ∧ ∃ signature, signature ∈ signatures ∧
      (BoundedSignature .ignoreAsciiCase bytes signature ∨ BoundedSignature .ignoreAsciiCase body signature)
  | .scopedTarget scope signatures =>
    Selected scope (method arrived) bytes ∧ ∃ signature, signature ∈ signatures ∧
      BoundedSignature .ignoreAsciiCase bytes signature
  | .scopedBody scope signatures =>
    Selected scope (method arrived) bytes ∧ ∃ signature, signature ∈ signatures ∧
      BoundedSignature .ignoreAsciiCase body signature
  | .queryAndFormLimits route limit =>
    route <+: bytes.takeWhile (· != 63) ∧
      ((∃ segment, segment ∈ (query bytes).splitOn 38 ∧ limit < (queryValue segment).length) ∨
        (∃ segment, segment ∈ body.splitOn 38 ∧ limit < (queryValue segment).length))
  | .bodyLimit route limit => route <+: bytes ∧ limit < body.length
  | .formLimit route limit =>
    route <+: bytes ∧ ∃ segment, segment ∈ body.splitOn 38 ∧ limit < (queryValue segment).length
  | .headerPresence route absent present =>
    route <+: bytes ∧ lookup absent (headers arrived) = none ∧
      ∃ value, lookup present (headers arrived) = some value
  | .routeOnly route => route <+: bytes
  | .trimmedHeader name expected =>
    ∃ value, lookup name (headers arrived) = some value ∧ equalFolded (trimAscii value) expected = true

/-- The executable policy tests are equivalent to their bounded region predicates. -/
theorem checkExact (policy : Policy) (arrived body : List Nat) :
    check policy arrived body = true ↔ Refuses policy arrived body := by
  cases policy <;> simp [check, Refuses, selectsExact, ← containsSignatureExact, queryLimitExact, and_assoc]
  case headerMissingOrValue route name expected =>
    cases lookup name (headers arrived) <;> simp
  case missingHeaders route verb names =>
    cases verb <;> simp
  case queryLimits route maxValue limit =>
    cases limit <;> simp
  case trimmedHeader name expected =>
    cases lookup name (headers arrived) <;> simp
  case headerPresence route absent present =>
    cases lookup present (headers arrived) <;> simp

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

/-- An empty original body cannot contain an entire nonempty signature. -/
private theorem noEmptyMatch (signature : List Nat) :
    ¬ BoundedSignature .ignoreAsciiCase [] signature := by
  rintro ⟨nonempty, offset, within, _⟩
  change offset + signature.length ≤ 0 at within
  have empty : signature.length = 0 := by omega
  exact nonempty (List.length_eq_zero_iff.mp empty)

/-- The prefix-scoped scanner continues on an available empty body. -/
theorem bodyOnlyEmpty (route : List Nat) (signatures : List (List Nat)) (input : Input)
    (ready : Available input []) : evaluate (.bodyOnly route signatures) input = .continue := by
  apply (continuationExact _ _ _ ready).mpr
  rintro ⟨_, signature, _, found⟩
  exact noEmptyMatch signature found

/-- The suffix-scoped scanner continues on an available empty body. -/
theorem bodySuffixEmpty (route : List Nat) (signatures : List (List Nat)) (input : Input)
    (ready : Available input []) : evaluate (.bodySuffix route signatures) input = .continue := by
  apply (continuationExact _ _ _ ready).mpr
  rintro ⟨_, signature, _, found⟩
  exact noEmptyMatch signature found

/-- A scanner restricted to the target continues on an empty target. -/
theorem scopedTargetEmpty (scope : TargetScope) (signatures : List (List Nat))
    (input : Input) (body : List Nat) (ready : Available input body)
    (empty : target input.head = []) : evaluate (.scopedTarget scope signatures) input = .continue := by
  apply (continuationExact _ _ _ ready).mpr
  rintro ⟨_, signature, _, found⟩
  rw [empty] at found
  exact noEmptyMatch signature found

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
