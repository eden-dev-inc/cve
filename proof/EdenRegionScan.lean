prelude
import EdenHeaderScan
import EdenEarlyScan
import EdenMultipart
import EdenMultipartDecoded
import EdenFormScan
import EdenHeaderFields

/-! Original-region contracts for complete-message signature policies. -/

namespace EdenRegionScan

open EdenTargetScan (Decision)
open EdenBodyScan (Input BoundedSignature containsSignature containsSignatureExact lowerAscii normalized)
open EdenCompleteScan (Available completeBody completeBodyExact originalAvailableExact path target)
open EdenHeaderScan (equalFolded method lookup headers trimTrailing query)
open EdenDecodedScan (foldedPrefix foldedPrefixExact)
open EdenFormScan (PriorityPolicy OperandPolicy formTarget priorityCheck priorityCheckExact PriorityMatch
  operandCheck operandCheckExact OperandMatch scanPriority scanPriorityExact PriorityRejected)
open EdenHeaderFields (Overlong anyOverlong anyOverlongFrom anyOverlongExact)

/-- The route, method and target predicates that gate a separate signature scan. -/
inductive TargetScope where
  | prefix (route : List Nat)
  | prefixAndMethod (route verb : List Nat)
  | markers (qualifiers : List (List Nat))
  | prefixedMarkers (route : List Nat) (qualifiers : List (List Nat))
  | methodAndMarker (verb marker : List Nat)
  | prefixAndQueryMarker (route marker : List Nat)
  | prefixOrMarker (route marker : List Nat)
  | pathPrefixOrMarker (route marker : List Nat)

/-- The scope checks only the request-target and method bytes. -/
def selects (scope : TargetScope) (verb bytes : List Nat) : Bool :=
  match scope with
  | .prefix route => route.isPrefixOf bytes
  | .prefixAndMethod route expected => route.isPrefixOf bytes && equalFolded verb expected
  | .markers qualifiers => qualifiers.any (containsSignature .ignoreAsciiCase bytes)
  | .prefixedMarkers route qualifiers =>
    route.isPrefixOf bytes && qualifiers.any (containsSignature .ignoreAsciiCase bytes)
  | .methodAndMarker expected marker =>
    equalFolded verb expected && containsSignature .ignoreAsciiCase bytes marker
  | .prefixAndQueryMarker route marker =>
    route.isPrefixOf bytes && containsSignature .ignoreAsciiCase (bytes.dropWhile (· != 63)) marker
  | .prefixOrMarker route marker =>
    route.isPrefixOf bytes || containsSignature .ignoreAsciiCase bytes marker
  | .pathPrefixOrMarker route marker =>
    route.isPrefixOf (bytes.takeWhile (· != 63)) || containsSignature .ignoreAsciiCase bytes marker

/-- Every selector marker occupies a complete window in the target bytes. -/
def Selected (scope : TargetScope) (verb bytes : List Nat) : Prop :=
  match scope with
  | .prefix route => route <+: bytes
  | .prefixAndMethod route expected => route <+: bytes ∧ equalFolded verb expected = true
  | .markers qualifiers =>
    ∃ qualifier, qualifier ∈ qualifiers ∧ BoundedSignature .ignoreAsciiCase bytes qualifier
  | .prefixedMarkers route qualifiers =>
    route <+: bytes ∧
      ∃ qualifier, qualifier ∈ qualifiers ∧ BoundedSignature .ignoreAsciiCase bytes qualifier
  | .methodAndMarker expected marker =>
    equalFolded verb expected = true ∧ BoundedSignature .ignoreAsciiCase bytes marker
  | .prefixAndQueryMarker route marker =>
    route <+: bytes ∧ BoundedSignature .ignoreAsciiCase (bytes.dropWhile (· != 63)) marker
  | .prefixOrMarker route marker => route <+: bytes ∨ BoundedSignature .ignoreAsciiCase bytes marker
  | .pathPrefixOrMarker route marker =>
    route <+: bytes.takeWhile (· != 63) ∨ BoundedSignature .ignoreAsciiCase bytes marker

/-- The selector is equivalent to its declared method, route and bounded-match conditions. -/
theorem selectsExact (scope : TargetScope) (verb bytes : List Nat) :
    selects scope verb bytes = true ↔ Selected scope verb bytes := by
  cases scope <;> simp [selects, Selected, containsSignatureExact]

/-- The declared routes, methods, and field labels used by the consistency rule. -/
structure FieldPolicy where
  /-- Selects requests whose identifiers can be compared. -/
  primaryTarget : List Nat
  /-- Selects requests that share the header and signature checks. -/
  alternateTarget : List Nat
  /-- Methods that reach the policy after target selection. -/
  allowedMethods : List (List Nat)
  /-- Methods that can compare identifiers on the primary target. -/
  compareMethods : List (List Nat)
  /-- Label preceding the identifier in the original target. -/
  targetLabel : List Nat
  /-- Label preceding the identifier in the original body. -/
  bodyLabel : List Nat
  /-- Header whose absence independently refuses a scoped request. -/
  requiredHeader : List Nat
  /-- Complete case-folded signatures checked in the original body. -/
  signatures : List (List Nat)

/-- Extract a nonempty identifier from the original target following its first label. -/
def targetField (label bytes : List Nat) : Option (List Nat) := do
  let offset ← EdenEarlyScan.firstMatch .ignoreAsciiCase bytes label
  let field := (bytes.drop (offset + 6)).takeWhile (fun b => b != 47 && b != 63 && b != 32)
  if field.isEmpty then none else some field

/-- Extract a nonempty identifier from the original body with the source's separators. -/
def bodyField (label bytes : List Nat) : Option (List Nat) := do
  let offset ← EdenEarlyScan.firstMatch .ignoreAsciiCase bytes label
  let field := ((bytes.drop (offset + 6)).dropWhile (fun b => b == 32 || b == 58 || b == 34)).takeWhile (· != 34)
  if field.isEmpty then none else some field

/-- A disagreement requires two original identifiers on the selected target and method. -/
def identifiersDisagree (policy : FieldPolicy) (verb bytes body : List Nat) : Bool :=
  containsSignature .ignoreAsciiCase bytes policy.primaryTarget &&
    policy.compareMethods.any (equalFolded verb) &&
    match targetField policy.targetLabel bytes, bodyField policy.bodyLabel body with
    | some left, some right => !equalFolded left right
    | _, _ => false

/-- Search an entire candidate window using the source's eight-bit accumulator. -/
def zeroAccumulator (needle window : List Nat) : Bool :=
  ((window.zip needle).foldl (fun acc (byte, expected) =>
    (acc + Nat.xor (lowerAscii byte) expected) % 256) 0) == 0

/-- Only offsets at which the complete window fits are inspected. -/
def accumulatorScan (needle body : List Nat) : Bool :=
  (List.range (body.length + 1 - needle.length)).any fun offset =>
    zeroAccumulator needle ((body.drop offset).take needle.length)

/-- A successful accumulator check witnesses a bounded original window. -/
theorem accumulatorExact (needle body : List Nat) :
    accumulatorScan needle body = true ↔
      ∃ offset, offset + needle.length ≤ body.length ∧
        zeroAccumulator needle ((body.drop offset).take needle.length) = true := by
  simp only [accumulatorScan, List.any_eq_true, List.mem_range]
  constructor
  · rintro ⟨offset, bound, found⟩
    exact ⟨offset, by omega, found⟩
  · rintro ⟨offset, bound, found⟩
    exact ⟨offset, by omega, found⟩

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
  | routeRegionMarkers (route : List Nat) (qualifiers signatures : List (List Nat))
  | headerLimit (name : List Nat) (limit : Nat)
  | bodyWithMissingHeader (route name : List Nat) (signatures : List (List Nat))
  | byteOrBody (route : List Nat) (byte : Nat) (signatures : List (List Nat))
  | scopedHeader (scope : TargetScope) (name : List Nat) (signatures : List (List Nat))
  | suffixMethodBodyMissing (route verb marker name : List Nat)
  | suffixRegionMissing (route marker name : List Nat)
  | bodyAccumulator (route needle : List Nat)
  | fieldConsistency (rules : FieldPolicy)
  | methodFormLimit (route verb : List Nat) (limit : Nat)
  | exactQueryLimit (route : List Nat) (limit : Nat)
  | headerNames (route : List Nat) (names : List (List Nat))
  | requiredBodyMarker (route marker : List Nat) (signatures : List (List Nat))
  | headerPair (first second : List Nat)
  | multipartFields (rules : EdenMultipart.Policy)
  | pathHostPrefix (route qualifier name allowed : List Nat)
  | exactMarkerOrRegion (route marker : List Nat) (signatures : List (List Nat))
  | suffixMethodMissing (route verb name : List Nat)
  | scopedMissingHeader (scope : TargetScope) (name : List Nat)
  | bodyMethodMissingHeader (route verb name marker : List Nat)
  | headerEquals (name expected : List Nat)
  | priorityFields (rules : PriorityPolicy)
  | operandField (rules : OperandPolicy)
  | bodyMarkersMissingHeader (route name : List Nat) (markers : List (List Nat))
  | headerMarkerBodyLimit (name marker : List Nat) (limit : Nat)
  | trimmedHeaderPrefixesBodyLimit (name : List Nat) (prefixes : List (List Nat)) (limit : Nat)
  | suffixLocatedLimits (route targetLabel bodyLabel : List Nat) (limit : Nat)
  | prefixLocatedMismatch (route label expected : List Nat)
  | suffixTargetMarker (route marker : List Nat)
  | overlongHeaderValue (limit : Nat)
  | headerByteAndSizeLimits (name : List Nat) (counted byteLimit sizeLimit : Nat)
  | frameMarkersBody (markers : List (List Nat)) (signature : List Nat)
  | decodedFieldValues (label : List Nat) (accepts : Nat → Bool)
  | exactPathRegionMarkers (route qualifier : List Nat) (targetOnly : Bool) (markers : List (List Nat))
  | labeledHeaderPrefix (name label : List Nat) (prefixes : List (List Nat))
  | decodedMultipart (rules : EdenMultipartDecoded.Policy)
  | bodyOriginPrefixMismatch (route marker name prefixBytes : List Nat)
  | prefixedHeaderValue (route name : List Nat) (choices : List (List Nat))
  | shortTargetMethodMissing (route marker verb name : List Nat)
  | preferredValue (rules : EdenFormScan.PreferredPolicy)
  | bodyQualifiedRegions (route : List Nat) (qualifiers signatures : List (List Nat))
  | quotedBodyMarker (route : List Nat) (labels : List (List Nat)) (marker : Nat)
  | cookieLimits (name : List Nat) (maxAssignments maxBytes : Nat)
  | suffixQualifiedRegions (route qualifier : List Nat) (signatures : List (List Nat))
  | qualifiedBodyValue (route qualifier label allowed : List Nat) (signatures : List (List Nat))
  | methodBodyMissing (route name : List Nat) (methods signatures : List (List Nat))

/-- Search the target and the original body independently under the same comparison. -/
def anyRegion (signatures : List (List Nat)) (bytes body : List Nat) : Bool :=
  signatures.any fun signature =>
    containsSignature .ignoreAsciiCase bytes signature || containsSignature .ignoreAsciiCase body signature

/-- A region result has a witness in one original view. -/
def RegionMatch (signatures : List (List Nat)) (bytes body : List Nat) : Prop :=
  ∃ signature, signature ∈ signatures ∧
    (BoundedSignature .ignoreAsciiCase bytes signature ∨ BoundedSignature .ignoreAsciiCase body signature)

/-- The executable region scan is equivalent to its bounded witness. -/
theorem anyRegionExact (signatures : List (List Nat)) (bytes body : List Nat) :
    anyRegion signatures bytes body = true ↔ RegionMatch signatures bytes body := by
  simp [anyRegion, RegionMatch, containsSignatureExact]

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

/-- Select the first folded label and its value from the same original region. -/
def locatedValue (region label : List Nat) (stopAtSpace : Bool) : Option (List Nat) :=
  (EdenEarlyScan.firstMatch .ignoreAsciiCase region label).map fun offset =>
    (region.drop (offset + label.length)).takeWhile (fun byte => byte != 38 && (!stopAtSpace || byte != 32))

/-- The located value occupies a range after the complete label in the original view. -/
theorem locatedValueBound (region label : List Nat) (stopAtSpace : Bool) (value : List Nat)
    (found : locatedValue region label stopAtSpace = some value) :
    ∃ offset, EdenEarlyScan.firstMatch .ignoreAsciiCase region label = some offset ∧
      offset + label.length + value.length ≤ region.length := by
  cases selected : EdenEarlyScan.firstMatch .ignoreAsciiCase region label with
  | none => simp [locatedValue, selected] at found
  | some offset =>
    have labelBound := EdenEarlyScan.firstMatchBound .ignoreAsciiCase region label offset selected
    let rest := region.drop (offset + label.length)
    have leading : (rest.takeWhile (fun byte => byte != 38 && (!stopAtSpace || byte != 32))) <+: rest := by
      simp [List.takeWhile_prefix]
    have valueBound := leading.length_le
    simp [locatedValue, selected] at found
    subst value
    simp only [rest, List.length_drop] at valueBound
    exact ⟨offset, rfl, by omega⟩

/-- Inspect only values after complete field names at the original parameter edges. -/
def decodedValues (label : List Nat) (accepts : Nat → Bool) (region : List Nat) : Bool :=
  scanPriority region [⟨label, .foldedEdge⟩]
    (fun value => (EdenDecodedScan.decode value).any (fun byte => !accepts byte))
    (region.length + 1) 0

/-- A positive result locates an original field whose decoded value violates the byte policy. -/
def RejectedDecodedValue (label : List Nat) (accepts : Nat → Bool) (region : List Nat) : Prop :=
  PriorityRejected region [⟨label, .foldedEdge⟩]
    (fun value => (EdenDecodedScan.decode value).any (fun byte => !accepts byte)) (region.length + 1) 0

/-- The bounded decoded lookup implements its declared rejection condition. -/
theorem decodedValuesExact (label : List Nat) (accepts : Nat → Bool) (region : List Nat) :
    decodedValues label accepts region = true ↔ RejectedDecodedValue label accepts region := by
  exact scanPriorityExact _ _ _ _ _

/-- Borrow the original suffix after the first complete label in a selected header. -/
def headerSuffix (name label arrived : List Nat) : Option (List Nat) := do
  let value ← lookup name (headers arrived)
  let offset ← EdenEarlyScan.firstMatch .ignoreAsciiCase value label
  pure (value.drop (offset + label.length))

/-- A returned suffix follows a complete label and stays within the selected header. -/
theorem headerSuffixBound (name label arrived suffix : List Nat)
    (found : headerSuffix name label arrived = some suffix) :
    ∃ value offset, lookup name (headers arrived) = some value ∧
      EdenEarlyScan.firstMatch .ignoreAsciiCase value label = some offset ∧
      offset + label.length + suffix.length ≤ value.length := by
  cases field : lookup name (headers arrived) with
  | none => simp [headerSuffix, field] at found
  | some value =>
    cases labelAt : EdenEarlyScan.firstMatch .ignoreAsciiCase value label with
    | none => simp [headerSuffix, field, labelAt] at found
    | some offset =>
      have inside := EdenEarlyScan.firstMatchBound .ignoreAsciiCase value label offset labelAt
      simp [headerSuffix, field, labelAt] at found
      subst suffix
      simp only [List.length_drop]
      exact ⟨value, offset, rfl, labelAt, by omega⟩

/-- Select bytes after the first complete label, provided its closing quote exists. -/
def quotedBodyValue (label body : List Nat) : Option (List Nat) := do
  let remainder ← EdenMultipart.labelTail body label
  if remainder.contains 39 then some (remainder.takeWhile (· != 39)) else none

/-- Count one assignment per cookie segment in the selected original value. -/
def cookieAssignments : Bool → List Nat → Nat
  | _, [] => 0
  | assigned, byte :: rest =>
    if byte == 61 then (if assigned then 0 else 1) + cookieAssignments true rest
    else cookieAssignments (assigned && byte != 59) rest

/-- The assignment count cannot exceed the original header byte count. -/
theorem cookieAssignmentsBound (assigned : Bool) (bytes : List Nat) :
    cookieAssignments assigned bytes ≤ bytes.length := by
  induction bytes generalizing assigned with
  | nil => simp [cookieAssignments]
  | cons byte rest earlier =>
    have pending := earlier true
    have continued := earlier (assigned && byte != 59)
    by_cases equalSign : byte = 61
    · cases assigned <;> simp [cookieAssignments, equalSign] <;> omega
    · simpa [cookieAssignments, equalSign] using Nat.le_trans continued (Nat.le_succ rest.length)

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
  | .routeRegionMarkers route qualifiers signatures =>
    route.isPrefixOf bytes && anyRegion qualifiers bytes body && anyRegion signatures bytes body
  | .headerLimit name limit =>
    ((lookup name (headers arrived)).map fun value => decide (limit < value.length)).getD false
  | .bodyWithMissingHeader route name signatures =>
    route.isPrefixOf bytes && (lookup name (headers arrived)).isNone &&
      signatures.any (containsSignature .ignoreAsciiCase body)
  | .byteOrBody route byte signatures =>
    route.isPrefixOf bytes && (body.contains byte || signatures.any (containsSignature .ignoreAsciiCase body))
  | .scopedHeader scope name signatures =>
    let value := (lookup name (headers arrived)).getD []
    selects scope (method arrived) bytes && signatures.any (containsSignature .ignoreAsciiCase value)
  | .suffixMethodBodyMissing route verb marker name =>
    route.isSuffixOf (path bytes) && equalFolded (method arrived) verb &&
      containsSignature .ignoreAsciiCase body marker && (lookup name (headers arrived)).isNone
  | .suffixRegionMissing route marker name =>
    route.isSuffixOf (path bytes) && anyRegion [marker] bytes body && (lookup name (headers arrived)).isNone
  | .bodyAccumulator route needle => route.isPrefixOf bytes && accumulatorScan needle body
  | .fieldConsistency rules =>
    let verb := method arrived
    anyRegion [rules.primaryTarget, rules.alternateTarget] bytes [] &&
      rules.allowedMethods.any (equalFolded verb) &&
      (identifiersDisagree rules verb bytes body ||
        (lookup rules.requiredHeader (headers arrived)).isNone ||
        rules.signatures.any (containsSignature .ignoreAsciiCase body))
  | .methodFormLimit route verb limit =>
    (bytes.takeWhile (· != 32) == route) && equalFolded (method arrived) verb && exceedsQueryLimit limit body
  | .exactQueryLimit route limit =>
    (bytes.takeWhile (· != 63) == route) && exceedsQueryLimit limit (query bytes)
  | .headerNames route names =>
    route.isPrefixOf bytes && names.any (fun name => (lookup name (headers arrived)).isSome)
  | .requiredBodyMarker route marker signatures =>
    route.isPrefixOf bytes && containsSignature .ignoreAsciiCase body marker && anyRegion signatures bytes body
  | .headerPair first second =>
    (lookup first (headers arrived)).isSome && (lookup second (headers arrived)).isSome
  | .multipartFields rules => EdenMultipart.check rules arrived body
  | .pathHostPrefix route qualifier name allowed =>
    route.isPrefixOf (path bytes) && containsSignature .ignoreAsciiCase bytes qualifier &&
      !allowed.isPrefixOf ((lookup name (headers arrived)).getD [])
  | .exactMarkerOrRegion route marker signatures =>
    route.isPrefixOf bytes && (anyRegion signatures bytes body || containsSignature .exact body marker)
  | .suffixMethodMissing route verb name =>
    route.isSuffixOf (path bytes) && equalFolded (method arrived) verb && (lookup name (headers arrived)).isNone
  | .scopedMissingHeader scope name =>
    selects scope (method arrived) bytes && (lookup name (headers arrived)).isNone
  | .bodyMethodMissingHeader route verb name marker =>
    route.isPrefixOf bytes && equalFolded (method arrived) verb &&
      containsSignature .ignoreAsciiCase body marker && (lookup name (headers arrived)).isNone
  | .headerEquals name expected => equalFolded ((lookup name (headers arrived)).getD []) expected
  | .priorityFields rules => priorityCheck rules (formTarget arrived) arrived body
  | .operandField rules => operandCheck rules (formTarget arrived) arrived body
  | .bodyMarkersMissingHeader route name markers =>
    route.isPrefixOf bytes && markers.all (containsSignature .ignoreAsciiCase body) &&
      (lookup name (headers arrived)).isNone
  | .headerMarkerBodyLimit name marker limit =>
    (lookup name (headers arrived)).any (fun value => containsSignature .ignoreAsciiCase value marker) &&
      decide (limit < body.length)
  | .trimmedHeaderPrefixesBodyLimit name prefixes limit =>
    (lookup name (headers arrived)).any (fun value =>
      prefixes.any (fun candidate => foldedPrefix candidate (trimTrailing value))) &&
      decide (limit < body.length)
  | .suffixLocatedLimits route targetLabel bodyLabel limit =>
    route.isSuffixOf (path bytes) &&
      ((locatedValue bytes targetLabel true).any (fun value => decide (limit < value.length)) ||
        (locatedValue body bodyLabel false).any (fun value => decide (limit < value.length)))
  | .prefixLocatedMismatch route label expected =>
    route.isPrefixOf bytes && (locatedValue bytes label true).any (fun value => !equalFolded value expected)
  | .suffixTargetMarker route marker =>
    route.isSuffixOf (path bytes) && containsSignature .ignoreAsciiCase bytes marker
  | .overlongHeaderValue limit => anyOverlong limit (headers arrived)
  | .headerByteAndSizeLimits name counted byteLimit sizeLimit =>
    (lookup name (headers arrived)).any fun value =>
      decide (byteLimit < (value.filter (· == counted)).length) || decide (sizeLimit < value.length)
  | .frameMarkersBody markers signature =>
    markers.any (containsSignature .ignoreAsciiCase arrived) &&
      containsSignature .ignoreAsciiCase body signature
  | .decodedFieldValues label accepts => decodedValues label accepts arrived || decodedValues label accepts body
  | .exactPathRegionMarkers route qualifier targetOnly markers =>
    let second := if targetOnly then [] else body
    (path bytes == route) && anyRegion [qualifier] bytes second && anyRegion markers bytes second
  | .labeledHeaderPrefix name label prefixes =>
    (headerSuffix name label arrived).any (fun value => prefixes.any (fun candidate => foldedPrefix candidate value))
  | .decodedMultipart rules => EdenMultipartDecoded.check rules arrived body
  | .bodyOriginPrefixMismatch route marker name prefixBytes =>
    let value := (lookup name (headers arrived)).getD []
    route.isPrefixOf bytes && containsSignature .ignoreAsciiCase body marker && !prefixBytes.isPrefixOf value
  | .prefixedHeaderValue route name choices =>
    route.isPrefixOf bytes &&
      (lookup name (headers arrived)).any (fun value => choices.any (fun candidate => foldedPrefix candidate value))
  | .shortTargetMethodMissing route marker verb name =>
    let short := bytes.takeWhile (· != 32)
    route.isPrefixOf short && containsSignature .ignoreAsciiCase short marker &&
      equalFolded (method arrived) verb && (lookup name (headers arrived)).isNone
  | .preferredValue rules => EdenFormScan.preferredCheck rules arrived body
  | .bodyQualifiedRegions route qualifiers signatures =>
    route.isPrefixOf bytes && qualifiers.any (containsSignature .ignoreAsciiCase body) &&
      anyRegion signatures bytes body
  | .quotedBodyMarker route labels marker =>
    route.isPrefixOf bytes && labels.any (fun label =>
      (quotedBodyValue label body).any (fun value => value.contains marker))
  | .cookieLimits name maxAssignments maxBytes =>
    (lookup name (headers arrived)).any (fun value =>
      decide (maxAssignments < cookieAssignments false value) || decide (maxBytes < value.length))
  | .suffixQualifiedRegions route qualifier signatures =>
    route.isSuffixOf (path bytes) && anyRegion [qualifier] bytes body && anyRegion signatures bytes body
  | .qualifiedBodyValue route qualifier label allowed signatures =>
    route.isPrefixOf bytes && containsSignature .ignoreAsciiCase body qualifier &&
      (locatedValue body label false).any (fun value =>
        signatures.any (containsSignature .ignoreAsciiCase value) &&
          !containsSignature .ignoreAsciiCase value allowed)
  | .methodBodyMissing route name methods signatures =>
    route.isPrefixOf bytes && methods.any (equalFolded (method arrived)) &&
      (lookup name (headers arrived)).isNone && signatures.any (containsSignature .ignoreAsciiCase body)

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
  | .routeRegionMarkers route qualifiers signatures =>
    route <+: bytes ∧ RegionMatch qualifiers bytes body ∧ RegionMatch signatures bytes body
  | .headerLimit name limit =>
    ∃ value, lookup name (headers arrived) = some value ∧ limit < value.length
  | .bodyWithMissingHeader route name signatures =>
    route <+: bytes ∧ lookup name (headers arrived) = none ∧
      ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase body signature
  | .byteOrBody route byte signatures =>
    route <+: bytes ∧
      (byte ∈ body ∨ ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase body signature)
  | .scopedHeader scope name signatures =>
    let value := (lookup name (headers arrived)).getD []
    Selected scope (method arrived) bytes ∧
      ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase value signature
  | .suffixMethodBodyMissing route verb marker name =>
    route <:+ path bytes ∧ equalFolded (method arrived) verb = true ∧
      BoundedSignature .ignoreAsciiCase body marker ∧ lookup name (headers arrived) = none
  | .suffixRegionMissing route marker name =>
    route <:+ path bytes ∧ RegionMatch [marker] bytes body ∧ lookup name (headers arrived) = none
  | .bodyAccumulator route needle =>
    route <+: bytes ∧ ∃ offset, offset + needle.length ≤ body.length ∧
      zeroAccumulator needle ((body.drop offset).take needle.length) = true
  | .fieldConsistency rules =>
    let verb := method arrived
    RegionMatch [rules.primaryTarget, rules.alternateTarget] bytes [] ∧
      (∃ candidate, candidate ∈ rules.allowedMethods ∧ equalFolded verb candidate = true) ∧
      ((identifiersDisagree rules verb bytes body = true ∨ lookup rules.requiredHeader (headers arrived) = none) ∨
        ∃ signature, signature ∈ rules.signatures ∧ BoundedSignature .ignoreAsciiCase body signature)
  | .methodFormLimit route verb limit =>
    bytes.takeWhile (· != 32) = route ∧ equalFolded (method arrived) verb = true ∧
      ∃ segment, segment ∈ body.splitOn 38 ∧ limit < (queryValue segment).length
  | .exactQueryLimit route limit =>
    bytes.takeWhile (· != 63) = route ∧
      ∃ segment, segment ∈ (query bytes).splitOn 38 ∧ limit < (queryValue segment).length
  | .headerNames route names =>
    route <+: bytes ∧ ∃ name, name ∈ names ∧ (lookup name (headers arrived)).isSome = true
  | .requiredBodyMarker route marker signatures =>
    route <+: bytes ∧ BoundedSignature .ignoreAsciiCase body marker ∧ RegionMatch signatures bytes body
  | .headerPair first second =>
    (lookup first (headers arrived)).isSome = true ∧ (lookup second (headers arrived)).isSome = true
  | .multipartFields rules => EdenMultipart.check rules arrived body = true
  | .pathHostPrefix route qualifier name allowed =>
    route <+: path bytes ∧ BoundedSignature .ignoreAsciiCase bytes qualifier ∧
      ¬ allowed <+: (lookup name (headers arrived)).getD []
  | .exactMarkerOrRegion route marker signatures =>
    route <+: bytes ∧ (RegionMatch signatures bytes body ∨ BoundedSignature .exact body marker)
  | .suffixMethodMissing route verb name =>
    route <:+ path bytes ∧ equalFolded (method arrived) verb = true ∧ lookup name (headers arrived) = none
  | .scopedMissingHeader scope name =>
    Selected scope (method arrived) bytes ∧ lookup name (headers arrived) = none
  | .bodyMethodMissingHeader route verb name marker =>
    route <+: bytes ∧ equalFolded (method arrived) verb = true ∧
      BoundedSignature .ignoreAsciiCase body marker ∧ lookup name (headers arrived) = none
  | .headerEquals name expected => equalFolded ((lookup name (headers arrived)).getD []) expected = true
  | .priorityFields rules => PriorityMatch rules (formTarget arrived) arrived body
  | .operandField rules => OperandMatch rules (formTarget arrived) arrived body
  | .bodyMarkersMissingHeader route name markers =>
    route <+: bytes ∧ (∀ marker ∈ markers, BoundedSignature .ignoreAsciiCase body marker) ∧
      lookup name (headers arrived) = none
  | .headerMarkerBodyLimit name marker limit =>
    (∃ value, lookup name (headers arrived) = some value ∧ BoundedSignature .ignoreAsciiCase value marker) ∧
      limit < body.length
  | .trimmedHeaderPrefixesBodyLimit name prefixes limit =>
    (∃ value, lookup name (headers arrived) = some value ∧
      ∃ candidate, candidate ∈ prefixes ∧ normalized .ignoreAsciiCase candidate <+:
        normalized .ignoreAsciiCase (trimTrailing value)) ∧ limit < body.length
  | .suffixLocatedLimits route targetLabel bodyLabel limit =>
    route <:+ path bytes ∧
      ((∃ value, locatedValue bytes targetLabel true = some value ∧ limit < value.length) ∨
        ∃ value, locatedValue body bodyLabel false = some value ∧ limit < value.length)
  | .prefixLocatedMismatch route label expected =>
    route <+: bytes ∧ ∃ value, locatedValue bytes label true = some value ∧ equalFolded value expected = false
  | .suffixTargetMarker route marker =>
    route <:+ path bytes ∧ BoundedSignature .ignoreAsciiCase bytes marker
  | .overlongHeaderValue limit => Overlong limit (headers arrived).length (headers arrived)
  | .headerByteAndSizeLimits name counted byteLimit sizeLimit =>
    ∃ value, lookup name (headers arrived) = some value ∧
      (byteLimit < (value.filter (· == counted)).length ∨ sizeLimit < value.length)
  | .frameMarkersBody markers signature =>
    (∃ marker, marker ∈ markers ∧ BoundedSignature .ignoreAsciiCase arrived marker) ∧
      BoundedSignature .ignoreAsciiCase body signature
  | .decodedFieldValues label accepts =>
    RejectedDecodedValue label accepts arrived ∨ RejectedDecodedValue label accepts body
  | .exactPathRegionMarkers route qualifier targetOnly markers =>
    let second := if targetOnly then [] else body
    path bytes = route ∧ RegionMatch [qualifier] bytes second ∧ RegionMatch markers bytes second
  | .labeledHeaderPrefix name label prefixes =>
    ∃ value, headerSuffix name label arrived = some value ∧
      ∃ candidate, candidate ∈ prefixes ∧ normalized .ignoreAsciiCase candidate <+:
        normalized .ignoreAsciiCase value
  | .decodedMultipart rules => EdenMultipartDecoded.Match rules arrived body
  | .bodyOriginPrefixMismatch route marker name prefixBytes =>
    route <+: bytes ∧ BoundedSignature .ignoreAsciiCase body marker ∧
      ¬ prefixBytes <+: (lookup name (headers arrived)).getD []
  | .prefixedHeaderValue route name choices =>
    route <+: bytes ∧ ∃ value, lookup name (headers arrived) = some value ∧
      ∃ candidate, candidate ∈ choices ∧ normalized .ignoreAsciiCase candidate <+:
        normalized .ignoreAsciiCase value
  | .shortTargetMethodMissing route marker verb name =>
    let short := bytes.takeWhile (· != 32)
    route <+: short ∧ BoundedSignature .ignoreAsciiCase short marker ∧
      equalFolded (method arrived) verb = true ∧ lookup name (headers arrived) = none
  | .preferredValue rules => EdenFormScan.PreferredMatch rules arrived body
  | .bodyQualifiedRegions route qualifiers signatures =>
    route <+: bytes ∧ (∃ qualifier, qualifier ∈ qualifiers ∧ BoundedSignature .ignoreAsciiCase body qualifier) ∧
      RegionMatch signatures bytes body
  | .quotedBodyMarker route labels marker =>
    route <+: bytes ∧ ∃ label, label ∈ labels ∧ ∃ value, quotedBodyValue label body = some value ∧ marker ∈ value
  | .cookieLimits name maxAssignments maxBytes =>
    ∃ value, lookup name (headers arrived) = some value ∧
      (maxAssignments < cookieAssignments false value ∨ maxBytes < value.length)
  | .suffixQualifiedRegions route qualifier signatures =>
    route <:+ path bytes ∧ RegionMatch [qualifier] bytes body ∧ RegionMatch signatures bytes body
  | .qualifiedBodyValue route qualifier label allowed signatures =>
    route <+: bytes ∧ BoundedSignature .ignoreAsciiCase body qualifier ∧
      ∃ value, locatedValue body label false = some value ∧
        (∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase value signature) ∧
        ¬ BoundedSignature .ignoreAsciiCase value allowed
  | .methodBodyMissing route name methods signatures =>
    route <+: bytes ∧ (∃ verb, verb ∈ methods ∧ equalFolded (method arrived) verb = true) ∧
      lookup name (headers arrived) = none ∧
      ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase body signature

/-- The executable policy tests are equivalent to their bounded region predicates. -/
theorem checkExact (policy : Policy) (arrived body : List Nat) :
    check policy arrived body = true ↔ Refuses policy arrived body := by
  cases policy <;> simp [check, Refuses, selectsExact, ← containsSignatureExact, queryLimitExact,
    anyRegionExact, accumulatorExact, priorityCheckExact, operandCheckExact, anyOverlong,
    anyOverlongExact, decodedValuesExact, EdenMultipartDecoded.checkExact, EdenFormScan.preferredCheckExact,
    and_assoc]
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
  case headerLimit name limit =>
    cases lookup name (headers arrived) <;> simp
  case headerMarkerBodyLimit name marker limit =>
    cases lookup name (headers arrived) <;> simp [containsSignatureExact]
  case trimmedHeaderPrefixesBodyLimit name prefixes limit =>
    cases lookup name (headers arrived) <;> simp [foldedPrefixExact]
  case suffixLocatedLimits route targetLabel bodyLabel limit =>
    cases locatedValue (target arrived) targetLabel true <;> cases locatedValue body bodyLabel false <;> simp
  case prefixLocatedMismatch route label expected =>
    cases locatedValue (target arrived) label true <;> simp
  case headerByteAndSizeLimits name counted byteLimit sizeLimit =>
    cases lookup name (headers arrived) <;> simp
  case labeledHeaderPrefix name label prefixes =>
    cases headerSuffix name label arrived <;> simp [foldedPrefixExact]
  case bodyOriginPrefixMismatch route marker name prefixBytes =>
    intro _ _
    let value := (lookup name (headers arrived)).getD []
    change prefixBytes.isPrefixOf value = false ↔ ¬ prefixBytes <+: value
    have equivalent : prefixBytes.isPrefixOf value = true ↔ prefixBytes <+: value := by simp
    rw [← equivalent]
    cases prefixBytes.isPrefixOf value <;> simp
  case prefixedHeaderValue route name choices =>
    cases lookup name (headers arrived) <;> simp [foldedPrefixExact]
  case quotedBodyMarker route labels marker =>
    intro _
    apply exists_congr
    intro label
    cases quotedBodyValue label body <;> simp
  case cookieLimits name maxAssignments maxBytes =>
    cases lookup name (headers arrived) <;> simp
  case qualifiedBodyValue route qualifier label allowed signatures =>
    cases locatedValue body label false <;> simp
  case pathHostPrefix route qualifier name allowed =>
    intro _ _
    let value := (lookup name (headers arrived)).getD []
    change (allowed.isPrefixOf value = false ↔ ¬ allowed <+: value)
    have equivalent : allowed.isPrefixOf value = true ↔ allowed <+: value := by simp
    rw [← equivalent]
    cases allowed.isPrefixOf value <;> simp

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

/-- The guard can refuse only a complete original message with a valid,
    fully arrived body range and the declared match on those exact bytes. -/
def OriginalFrameRefusal (policy : Policy) : Prop :=
  ∀ (headers : EdenRequestReadiness.Headers) (arrived : List Nat) (complete : Bool)
      (extent : UInt32) (range : EdenBodyScan.OriginalRange),
    evaluate policy (EdenBodyScan.originalInput headers arrived complete extent range) = .refuse ↔
      (∃ count, headers = .ready count) ∧ complete = true ∧ range.Valid extent ∧
        range.stop.toNat ≤ arrived.length ∧ Refuses policy arrived (range.slice arrived)

/-- Compose the region rule with the public SDK's original range contract. -/
theorem originalFrameRefusalExact (policy : Policy) : OriginalFrameRefusal policy := by
  intro headers arrived complete extent range
  rw [refusalExact]
  constructor
  · rintro ⟨body, available, refused⟩
    obtain ⟨ready, finished, valid, present, rfl⟩ :=
      (originalAvailableExact headers arrived complete extent range body).mp available
    exact ⟨ready, finished, valid, present, refused⟩
  · rintro ⟨ready, finished, valid, present, refused⟩
    exact ⟨range.slice arrived, (originalAvailableExact headers arrived complete extent range _).mpr
      ⟨ready, finished, valid, present, rfl⟩, refused⟩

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
