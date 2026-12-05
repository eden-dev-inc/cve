prelude
import EdenBodyScan
import EdenDecodedScan
import EdenFormScan
import EdenHeaderFields
import EdenScanLimits

/-! Request decisions whose route and readiness checks precede the final scan. -/

namespace EdenEarlyScan

open EdenTargetScan (Decision target)
open EdenBodyScan (Input Comparison containsSignature containsSignatureExact BoundedSignature
  normalized normalizedLength readBody OriginalRange originalInput originalBytesReady readOriginalBytes)
open EdenDecodedScan (DecodedPolicy foldedPrefix decode scanDecoded scanDecodedExact Rejected
  domainText domainTextExact AcceptedText)
open EdenFormScan (EncodedPolicy encodedCheck encodedCheckExact EncodedMatch)
open EdenHeaderFields (originCheck originCheckExact OriginMismatch)
open EdenHeaderScan (equalFolded)
open EdenScanLimits (RunPolicy RunMatch scanRunsFrom scanRunsExact peakFrom ReachesAbove peakFromExact)
open EdenScanLimits (unpairedCheck unpairedCheckExact UnpairedMatch)

/-- The source evaluator selects the original frame, first line or original body. -/
inductive Policy where
  | frameMarkers (route : List Nat) (comparison : Comparison) (refuseOnMatch : Bool)
      (signatures : List (List Nat))
  | framePrefixBody (route : List Nat) (required : Option (List Nat)) (signatures : List (List Nat))
  | lineScopeBody (route qualifier : List Nat) (signatures : List (List Nat))
  | frameField (route label decoration expected : List Nat)
  | lineScopeValue (prefixes : List (List Nat)) (route qualifier label : List Nat)
      (signatures : List (List Nat))
  | querySignatures (exact folded : List (List Nat))
  | routedQuery (route : List Nat) (signatures : List (List Nat))
  | frameMarkerBody (route marker signature : List Nat)
  | frameAndBody (route : List Nat) (frameSignatures bodySignatures : List (List Nat))
  | absentFrameAndBody (route frameMarker : List Nat) (signatures : List (List Nat))
  | targetValuePrefix (route label signature : List Nat)
  | qualifiedFrameAbsence (route qualifier marker : List Nat)
  | decodedZones (route : List Nat) (rules : DecodedPolicy)
  | domainStrings (route : List Nat) (accepts : Nat → Bool)
  | encodedField (rules : EncodedPolicy)
  | originAgreement (requestPrefix originName hostName : List Nat)
  | routedFoldedBody (route : List Nat) (signatures : List (List Nat))
  | routedRuns (route : List Nat) (rules : RunPolicy)
  | routedTargetMarkers (route : List Nat) (signatures : List (List Nat))
  | foldedFrameField (route label decoration expected : List Nat)
  | routedBodyLimit (route : List Nat) (limit : Nat)
  | routedNestingLimit (route : List Nat) (limit : Nat)
  | allRoutedBody (route : List Nat) (signatures : List (List Nat))
  | frameValueLimit (label decoration : List Nat) (limit : Nat)
  | unpairedByteLimit (lead : Nat) (continues : Nat → Bool) (limit : Nat)

/-- Refuse when no declared case-folded signature appears in the frame. -/
def Policy.absentFrameMarkers (route : List Nat) (signatures : List (List Nat)) : Policy :=
  .frameMarkers route .ignoreAsciiCase false signatures

/-- Select the route from the region used by this evaluator. -/
def selectRoute (policy : Policy) (head : List Nat) : Option Bool :=
  match policy with
  | .frameMarkers route _ _ _ | .frameField route _ _ _ | .frameAndBody route _ _ |
      .targetValuePrefix route _ _ | .absentFrameAndBody route _ _ |
      .foldedFrameField route _ _ _ | .routedRuns route _ | .routedFoldedBody route _ |
      .routedTargetMarkers route _ | .routedBodyLimit route _ | .routedNestingLimit route _ |
      .allRoutedBody route _ =>
    (target head).map route.isPrefixOf
  | .framePrefixBody route _ _ | .frameMarkerBody route _ _ => some (route.isPrefixOf head)
  | .lineScopeBody route qualifier _ =>
    let line := head.takeWhile (· != 13)
    some (route.isPrefixOf line && containsSignature .exact line qualifier)
  | .lineScopeValue prefixes route qualifier _ _ =>
    let line := head.takeWhile (· != 13)
    some (prefixes.any (fun candidate => candidate.isPrefixOf line) &&
      containsSignature .exact line route && containsSignature .exact line qualifier)
  | .querySignatures .. => (target head).map (fun _ => true)
  | .routedQuery route _ =>
    (target head).map fun bytes => route.isPrefixOf bytes && bytes.contains 63
  | .qualifiedFrameAbsence route qualifier _ =>
    (target head).map fun bytes =>
      route.isPrefixOf bytes && containsSignature .ignoreAsciiCase bytes qualifier
  | .decodedZones route _ | .domainStrings route _ => (target head).map (foldedPrefix route)
  | .encodedField rules => (target head).map rules.route.isPrefixOf
  | .originAgreement requestPrefix _ _ => some (requestPrefix.isPrefixOf (head.takeWhile (· != 13)))
  | .frameValueLimit .. | .unpairedByteLimit .. => some true

/-- Policies with completeness-first readiness wait before selecting a route. -/
def completesBeforeRoute : Policy → Bool
  | .frameField .. | .qualifiedFrameAbsence .. | .decodedZones .. | .domainStrings .. |
      .encodedField .. | .originAgreement .. | .routedFoldedBody .. | .routedRuns .. |
      .foldedFrameField .. | .frameValueLimit .. | .unpairedByteLimit .. => true
  | _ => false

/-- Only the target-query evaluator can finish without the completion signal. -/
def requiresCompletion : Policy → Bool
  | .querySignatures .. => false
  | _ => true

/-- The source that supplied the bytes to the scanner. -/
inductive OriginalRegion where
  | frame
  | target
  | query
  | body

/-- An SDK observation either supplies a region and its bytes or stops the scan. -/
inductive Selection where
  | failure
  | needMore
  | outsideScope
  | available (region : OriginalRegion) (bytes : List Nat)

/-- Read only the original body view after its range and byte gates. -/
def observedBody (input : Input) : Selection :=
  match readBody input with
  | .failure => .failure
  | .needMore => .needMore
  | .outsideScope => .outsideScope
  | .body bytes => .available .body bytes

/-- Apply a secondary scope predicate only after the original body has arrived. -/
def filterBody (input : Input) (keep : Unit → Bool) : Selection :=
  match observedBody input with
  | .available region body =>
    if keep () then .available region body else .outsideScope
  | outcome => outcome

/-- Select the scan source after the readiness and route gates have passed. -/
def scanRegion (policy : Policy) (input : Input) : Selection :=
  match policy with
  | .frameMarkers .. | .frameField .. | .qualifiedFrameAbsence .. | .originAgreement .. |
      .foldedFrameField .. | .frameValueLimit .. =>
    .available .frame input.head
  | .unpairedByteLimit lead continues limit =>
    if unpairedCheck lead continues limit input.head then .available .frame input.head
    else observedBody input
  | .framePrefixBody .. | .lineScopeBody .. | .lineScopeValue .. => observedBody input
  | .targetValuePrefix .. | .decodedZones .. | .domainStrings .. | .encodedField .. |
      .routedFoldedBody .. | .routedRuns .. | .routedBodyLimit .. | .routedNestingLimit .. |
      .allRoutedBody .. =>
    observedBody input
  | .routedTargetMarkers .. => .available .target ((target input.head).getD [])
  | .frameAndBody _ frameSignatures _ =>
    filterBody input fun _ => frameSignatures.any (containsSignature .ignoreAsciiCase input.head)
  | .absentFrameAndBody _ marker _ =>
    filterBody input fun _ => !containsSignature .ignoreAsciiCase input.head marker
  | .frameMarkerBody _ marker _ =>
    if containsSignature .exact input.head marker then observedBody input else .outsideScope
  | .querySignatures .. | .routedQuery .. =>
    let bytes := (target input.head).getD []
    .available .query ((bytes.dropWhile (· != 63)).drop 1)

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
      else if requiresCompletion policy && !input.complete then .needMore
      else scanRegion policy input

/-- Relate the selected bytes to their actual source in the original input.
    Only the body branch requires an ordered, valid and fully arrived range. -/
def OriginalBytes (region : OriginalRegion) (arrived : List Nat) (extent : UInt32)
    (range : OriginalRange) (bytes : List Nat) : Prop :=
  match region with
  | .frame => bytes = arrived
  | .target => bytes = (target arrived).getD []
  | .query => bytes = ((((target arrived).getD []).dropWhile (· != 63)).drop 1)
  | .body => range.Valid extent ∧ range.stop.toNat ≤ arrived.length ∧ bytes = range.slice arrived

private theorem observedBodyOriginal (observations : EdenRequestReadiness.Headers) (arrived : List Nat)
    (complete : Bool) (extent : UInt32) (range : OriginalRange) (region : OriginalRegion)
    (bytes : List Nat)
    (selected : observedBody (originalInput observations arrived complete extent range) =
      .available region bytes) :
    OriginalBytes region arrived extent range bytes := by
  cases observations with
  | unavailable => simp [observedBody, readBody, originalInput] at selected
  | pending => simp [observedBody, readBody, originalInput] at selected
  | ready count =>
    cases read : readOriginalBytes arrived complete extent range with
    | error reason => simp [observedBody, readBody, originalInput, read] at selected
    | ok result =>
      cases result with
      | unavailable => simp [observedBody, readBody, originalInput, read] at selected
      | pending => simp [observedBody, readBody, originalInput, read] at selected
      | ready body =>
        have same : OriginalRegion.body = region ∧ body = bytes := by
          simpa [observedBody, readBody, originalInput, read] using selected
        obtain ⟨rfl, rfl⟩ := same
        obtain ⟨valid, present, slice⟩ := (originalBytesReady arrived complete extent range body).mp read
        exact ⟨valid, present, slice.symm⟩

private theorem preserveOriginalBytes (arrived : List Nat) (extent : UInt32) (range : OriginalRange)
    {region other : OriginalRegion} {bytes data : List Nat}
    (same : Selection.available other data = .available region bytes)
    (source : OriginalBytes other arrived extent range data) :
    OriginalBytes region arrived extent range bytes := by
  cases same
  exact source

private theorem filteredBodyOriginal (observations : EdenRequestReadiness.Headers) (arrived : List Nat)
    (complete : Bool) (extent : UInt32) (range : OriginalRange) (keep : Unit → Bool)
    (region : OriginalRegion) (bytes : List Nat)
    (selected : filterBody (originalInput observations arrived complete extent range) keep =
      .available region bytes) :
    OriginalBytes region arrived extent range bytes := by
  unfold filterBody at selected
  cases observed : observedBody (originalInput observations arrived complete extent range) with
  | failure => simp [observed] at selected
  | needMore => simp [observed] at selected
  | outsideScope => simp [observed] at selected
  | available kind data =>
    simp only [observed] at selected
    split at selected
    · exact preserveOriginalBytes arrived extent range selected
        (observedBodyOriginal observations arrived complete extent range kind data observed)
    · cases selected

private theorem scanRegionOriginal (policy : Policy) (observations : EdenRequestReadiness.Headers)
    (arrived : List Nat) (complete : Bool) (extent : UInt32) (range : OriginalRange)
    (region : OriginalRegion) (bytes : List Nat)
    (selected : scanRegion policy (originalInput observations arrived complete extent range) =
      .available region bytes) : OriginalBytes region arrived extent range bytes := by
  have bodySource := observedBodyOriginal observations arrived complete extent range region bytes
  have filteredSource := fun keep =>
    filteredBodyOriginal observations arrived complete extent range keep region bytes
  cases policy <;> simp only [scanRegion] at selected
  all_goals first
    | exact bodySource selected
    | exact filteredSource _ selected
    | exact preserveOriginalBytes arrived extent range selected rfl
    | skip
  case unpairedByteLimit lead continues limit =>
    split at selected
    · exact preserveOriginalBytes arrived extent range selected rfl
    · exact bodySource selected
  case frameMarkerBody route marker signature =>
    split at selected
    · exact bodySource selected
    · cases selected

private theorem scanRegionAfterGates (policy : Policy) (input : Input)
    (region : OriginalRegion) (bytes : List Nat)
    (selected : select policy input = some (.available region bytes)) :
    scanRegion policy input = .available region bytes := by
  cases headers : input.headers with
  | unavailable => simp [select, headers] at selected
  | pending => simp [select, headers] at selected
  | ready count =>
    simp only [select, headers] at selected
    split at selected
    · cases selected
    · cases route : selectRoute policy input.head with
      | none => simp [route] at selected
      | some active =>
        cases active
        · simp [route] at selected
        · simp [route] at selected
          split at selected
          · cases selected
          · exact selected

/-- Find the first complete occurrence under the source's comparison. -/
def firstMatch (comparison : Comparison) (frame label : List Nat) : Option Nat :=
  let needle := normalized comparison label
  let bytes := normalized comparison frame
  if needle.isEmpty then none
  else (List.range (bytes.length + 1 - needle.length)).find?
    (fun offset => needle.isPrefixOf (bytes.drop offset))

/-- The located label ends within the original bytes. -/
theorem firstMatchBound (comparison : Comparison) (frame label : List Nat) (offset : Nat)
    (located : firstMatch comparison frame label = some offset) :
    offset + label.length ≤ frame.length := by
  simp only [firstMatch, normalizedLength] at located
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
  (firstMatch .ignoreAsciiCase frame label).map fun offset =>
    let bytes := fieldLine ((frame.drop (offset + label.length)).dropWhile isSpace)
    if decoration.isPrefixOf bytes then bytes.drop decoration.length else bytes

/-- Inspect the selected region, using the original target separately when declared. -/
def check (policy : Policy) (head bytes : List Nat) : Bool :=
  match policy with
  | .frameMarkers _ comparison refuseOnMatch signatures =>
    if refuseOnMatch then signatures.any (containsSignature comparison bytes)
    else signatures.all fun signature => !containsSignature comparison bytes signature
  | .framePrefixBody _ required signatures =>
    (required.map (containsSignature .exact bytes)).getD true &&
      signatures.any (containsSignature .exact bytes)
  | .lineScopeBody _ _ signatures => signatures.any (containsSignature .exact bytes)
  | .frameField _ label decoration expected => fieldValue bytes label decoration == some expected
  | .lineScopeValue _ _ _ label signatures =>
    ((firstMatch .exact bytes label).map fun offset =>
      signatures.any (containsSignature .exact (bytes.drop (offset + label.length)))).getD false
  | .querySignatures exact folded =>
    exact.any (containsSignature .exact bytes) || folded.any (containsSignature .ignoreAsciiCase bytes)
  | .routedQuery _ signatures => signatures.any (containsSignature .ignoreAsciiCase bytes)
  | .frameMarkerBody _ _ signature => containsSignature .exact bytes signature
  | .frameAndBody _ _ signatures | .absentFrameAndBody _ _ signatures =>
    signatures.any (containsSignature .ignoreAsciiCase bytes)
  | .targetValuePrefix _ label signature =>
    ((firstMatch .exact bytes label).map fun offset =>
      signature.isPrefixOf (bytes.drop (offset + label.length))).getD false
  | .qualifiedFrameAbsence _ _ marker => !containsSignature .ignoreAsciiCase bytes marker
  | .decodedZones _ rules =>
    scanDecoded rules false (decode ((target head).getD [])) ||
      scanDecoded rules false (decode bytes)
  | .domainStrings _ accepts => !domainText accepts false bytes
  | .encodedField rules =>
    encodedCheck rules bytes || encodedCheck rules ((target head).getD [])
  | .originAgreement _ originName hostName => originCheck originName hostName bytes
  | .routedFoldedBody _ signatures => signatures.any (containsSignature .ignoreAsciiCase bytes)
  | .routedRuns _ rules =>
    scanRunsFrom rules bytes.length bytes || scanRunsFrom rules head.length head
  | .routedTargetMarkers _ signatures => signatures.any (containsSignature .ignoreAsciiCase bytes)
  | .foldedFrameField _ label decoration expected =>
    (fieldValue bytes label decoration).any (fun value => equalFolded value expected)
  | .routedBodyLimit _ limit => decide (limit < bytes.length)
  | .routedNestingLimit _ limit => decide (limit < peakFrom 0 bytes)
  | .allRoutedBody _ signatures => signatures.all (containsSignature .ignoreAsciiCase bytes)
  | .frameValueLimit label decoration limit =>
    (fieldValue bytes label decoration).any fun value => decide (limit < value.length)
  | .unpairedByteLimit lead continues limit => unpairedCheck lead continues limit bytes

/-- The selected original region and, where declared, the target determine refusal. -/
def Refuses (policy : Policy) (head bytes : List Nat) : Prop :=
  match policy with
  | .frameMarkers _ comparison refuseOnMatch signatures =>
    if refuseOnMatch then ∃ signature, signature ∈ signatures ∧ BoundedSignature comparison bytes signature
    else ∀ signature ∈ signatures, ¬ BoundedSignature comparison bytes signature
  | .framePrefixBody _ required signatures =>
    (∀ signature, required = some signature → BoundedSignature .exact bytes signature) ∧
      ∃ signature, signature ∈ signatures ∧ BoundedSignature .exact bytes signature
  | .lineScopeBody _ _ signatures =>
    ∃ signature, signature ∈ signatures ∧ BoundedSignature .exact bytes signature
  | .frameField _ label decoration expected => fieldValue bytes label decoration = some expected
  | .lineScopeValue _ _ _ label signatures =>
    ∃ offset, firstMatch .exact bytes label = some offset ∧
      ∃ signature, signature ∈ signatures ∧
        BoundedSignature .exact (bytes.drop (offset + label.length)) signature
  | .querySignatures exact folded =>
    (∃ signature, signature ∈ exact ∧ BoundedSignature .exact bytes signature) ∨
      ∃ signature, signature ∈ folded ∧ BoundedSignature .ignoreAsciiCase bytes signature
  | .routedQuery _ signatures =>
    ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase bytes signature
  | .frameMarkerBody _ _ signature => BoundedSignature .exact bytes signature
  | .frameAndBody _ _ signatures | .absentFrameAndBody _ _ signatures =>
    ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase bytes signature
  | .targetValuePrefix _ label signature =>
    ∃ offset, firstMatch .exact bytes label = some offset ∧
      signature <+: bytes.drop (offset + label.length)
  | .qualifiedFrameAbsence _ _ marker => ¬ BoundedSignature .ignoreAsciiCase bytes marker
  | .decodedZones _ rules =>
    Rejected rules false (decode ((target head).getD [])) ∨
      Rejected rules false (decode bytes)
  | .domainStrings _ accepts => ¬ AcceptedText accepts false bytes
  | .encodedField rules =>
    EncodedMatch rules bytes ∨ EncodedMatch rules ((target head).getD [])
  | .originAgreement _ originName hostName => OriginMismatch originName hostName bytes
  | .routedFoldedBody _ signatures =>
    ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase bytes signature
  | .routedRuns _ rules => RunMatch rules bytes.length bytes ∨ RunMatch rules head.length head
  | .routedTargetMarkers _ signatures =>
    ∃ signature, signature ∈ signatures ∧ BoundedSignature .ignoreAsciiCase bytes signature
  | .foldedFrameField _ label decoration expected =>
    ∃ value, fieldValue bytes label decoration = some value ∧ equalFolded value expected = true
  | .routedBodyLimit _ limit => limit < bytes.length
  | .routedNestingLimit _ limit => ReachesAbove limit 0 bytes
  | .allRoutedBody _ signatures =>
    ∀ signature ∈ signatures, BoundedSignature .ignoreAsciiCase bytes signature
  | .frameValueLimit label decoration limit =>
    ∃ value, fieldValue bytes label decoration = some value ∧ limit < value.length
  | .unpairedByteLimit lead continues limit => UnpairedMatch lead continues limit bytes

/-- The scan result is equivalent to its bounded matching or field predicate. -/
theorem checkExact (policy : Policy) (head bytes : List Nat) :
    check policy head bytes = true ↔ Refuses policy head bytes := by
  cases policy with
  | frameMarkers route comparison refuseOnMatch signatures =>
    cases refuseOnMatch with
    | true => simp [check, Refuses, containsSignatureExact]
    | false =>
      simp only [check, Refuses, Bool.false_eq_true, ite_false, List.all_eq_true]
      constructor
      · intro allMissing signature member found
        have scanned := (containsSignatureExact _ _ _).mpr found
        have missing := allMissing signature member
        simp [scanned] at missing
      · intro allMissing signature member
        cases found : containsSignature comparison bytes signature with
        | false => rfl
        | true => exact (allMissing signature member ((containsSignatureExact _ _ _).mp found)).elim
  | framePrefixBody route required signatures =>
    cases required <;> simp [check, Refuses, containsSignatureExact]
  | lineScopeBody route qualifier signatures => simp [check, Refuses, containsSignatureExact]
  | frameField route label decoration expected => simp [check, Refuses]
  | lineScopeValue prefixes route qualifier label signatures =>
    cases found : firstMatch .exact bytes label <;> simp [check, Refuses, found, containsSignatureExact]
  | querySignatures exact folded => simp [check, Refuses, containsSignatureExact]
  | routedQuery route signatures => simp [check, Refuses, containsSignatureExact]
  | frameMarkerBody route marker signature => simp [check, Refuses, containsSignatureExact]
  | frameAndBody route frameSignatures signatures => simp [check, Refuses, containsSignatureExact]
  | absentFrameAndBody route marker signatures => simp [check, Refuses, containsSignatureExact]
  | targetValuePrefix route label signature =>
    cases found : firstMatch .exact bytes label <;> simp [check, Refuses, found]
  | qualifiedFrameAbsence route qualifier marker =>
    cases found : containsSignature .ignoreAsciiCase bytes marker <;>
      simp [check, Refuses, ← containsSignatureExact, found]
  | decodedZones route rules => simp [check, Refuses, scanDecodedExact]
  | domainStrings route accepts =>
    cases wellShaped : domainText accepts false bytes <;>
      simp [check, Refuses, ← domainTextExact, wellShaped]
  | encodedField rules => simp [check, Refuses, encodedCheckExact]
  | originAgreement requestPrefix originName hostName => simp [check, Refuses, originCheckExact]
  | routedFoldedBody route signatures => simp [check, Refuses, containsSignatureExact]
  | routedRuns route rules => simp [check, Refuses, scanRunsExact]
  | routedTargetMarkers route signatures => simp [check, Refuses, containsSignatureExact]
  | foldedFrameField route label decoration expected =>
    cases selected : fieldValue bytes label decoration <;> simp [check, Refuses, selected]
  | routedBodyLimit route limit => simp [check, Refuses]
  | routedNestingLimit route limit => simp [check, Refuses, peakFromExact]
  | allRoutedBody route signatures => simp [check, Refuses, containsSignatureExact]
  | frameValueLimit label decoration limit =>
    cases selected : fieldValue bytes label decoration <;> simp [check, Refuses, selected]
  | unpairedByteLimit lead continues limit => simp [check, Refuses, unpairedCheckExact]

/-- Finish policy evaluation after the ordered SDK gates. -/
def evaluate (policy : Policy) (input : Input) : Option Decision :=
  (select policy input).map fun
    | .failure => .failure
    | .needMore => .needMore
    | .outsideScope => .continue
    | .available _ bytes => if check policy input.head bytes then .refuse else .continue

/-- A complete frame whose count reaches the limit refuses before any body observation. -/
theorem frameLimitRefuses (lead : Nat) (continues : Nat → Bool) (limit count : Nat) (input : Input)
    (ready : input.headers = .ready count) (complete : input.complete = true)
    (matched : UnpairedMatch lead continues limit input.head) :
    evaluate (.unpairedByteLimit lead continues limit) input = some .refuse := by
  have detected := (unpairedCheckExact _ _ _ _).mpr matched
  simp [evaluate, select, scanRegion, ready, complete, completesBeforeRoute, selectRoute,
    requiresCompletion, check, detected]

/-- Refusal requires both a selected region and its exact scan predicate. -/
def RefusalContract (policy : Policy) : Prop :=
  ∀ input, evaluate policy input = some .refuse ↔
    ∃ region bytes, select policy input = some (.available region bytes) ∧ Refuses policy input.head bytes

/-- Exhaust the gate and scanner outcomes to establish refusal. -/
theorem refusalExact (policy : Policy) : RefusalContract policy := by
  intro input
  cases observed : select policy input with
  | none => simp [evaluate, observed]
  | some state =>
    cases state <;> simp [evaluate, observed, ← checkExact]
    constructor
    · intro found
      exact ⟨_, _, ⟨rfl, rfl⟩, found⟩
    · rintro ⟨_, _, ⟨rfl, rfl⟩, found⟩
      exact found

/-- Refusal retains the source-specific gates and witnesses the exact bytes
    supplied by the frame, target, query or qualified SDK body range. -/
def OriginalFrameRefusal (policy : Policy) : Prop :=
  ∀ (observations : EdenRequestReadiness.Headers) (arrived : List Nat) (complete : Bool)
      (extent : UInt32) (range : OriginalRange),
    evaluate policy (originalInput observations arrived complete extent range) = some .refuse ↔
      ∃ region bytes, select policy (originalInput observations arrived complete extent range) =
        some (.available region bytes) ∧ OriginalBytes region arrived extent range bytes ∧
        Refuses policy arrived bytes

/-- Join each ordered gate and scan to the region it actually uses. -/
theorem originalFrameRefusalExact (policy : Policy) : OriginalFrameRefusal policy := by
  intro observations arrived complete extent range
  rw [refusalExact]
  constructor
  · rintro ⟨region, bytes, selected, refused⟩
    exact ⟨region, bytes, selected, scanRegionOriginal policy observations arrived complete extent range
      region bytes (scanRegionAfterGates policy _ region bytes selected), refused⟩
  · rintro ⟨region, bytes, selected, _, refused⟩
    exact ⟨region, bytes, selected, refused⟩

/-- A selected region continues exactly when the predicate misses. -/
def ContinuationContract (policy : Policy) : Prop :=
  ∀ input region bytes, select policy input = some (.available region bytes) →
    (evaluate policy input = some .continue ↔ ¬ Refuses policy input.head bytes)

/-- The decision is exhaustive for a selected, readable region. -/
theorem continuationExact (policy : Policy) : ContinuationContract policy := by
  intro input region bytes selected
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
    requiresCompletion policy = true →
    selectRoute policy input.head = some true →
    evaluate policy input = some .needMore

/-- An incomplete in-scope request cannot be refused by the final scan. -/
theorem incompleteWaits (policy : Policy) : IncompleteContract policy := by
  intro input count ready incomplete waits routed
  cases timing : completesBeforeRoute policy <;> simp [evaluate, select, ready, incomplete, waits, routed, timing]

/-- A completeness-first guard waits before any route classification. -/
theorem completenessFirstWaits (policy : Policy) (input : Input) (count : Nat)
    (ready : input.headers = .ready count) (incomplete : input.complete = false)
    (first : completesBeforeRoute policy = true) : evaluate policy input = some .needMore := by
  simp [evaluate, select, ready, incomplete, first]

/-- Changing only the completion bit leaves the target-query result unchanged. -/
theorem queryIgnoresCompletion (exact folded : List (List Nat)) (input : Input) :
    evaluate (.querySignatures exact folded) { input with complete := false } =
      evaluate (.querySignatures exact folded) { input with complete := true } := by
  cases input.headers <;>
    simp [evaluate, select, scanRegion, completesBeforeRoute, requiresCompletion]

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
