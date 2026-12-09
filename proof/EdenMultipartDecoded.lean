prelude
import EdenMultipart

/-! Original multipart field selection and bounded decoded signature matching. -/

namespace EdenMultipartDecoded

open EdenBodyScan (BoundedSignature containsSignature containsSignatureExact normalized)
open EdenDecodedScan (foldedPrefix foldedPrefixExact decode decodeFromBound)
open EdenEarlyScan (firstMatch firstMatchBound)

/-- The reviewed guard supplies its route, boundary label and match predicates. -/
structure Policy where
  /-- Case-folded route prefix on the SDK-qualified target. -/
  route : List Nat
  /-- Label immediately preceding an original boundary value. -/
  boundaryLabel : List Nat
  /-- Signatures checked in the decoded part headers. -/
  media : List (List Nat)
  /-- Signatures checked in the corresponding decoded part content. -/
  markers : List (List Nat)

/-- Select the first case-folded match. The source also accepts an empty search key. -/
def findFolded (bytes label : List Nat) : Option Nat :=
  if label.isEmpty then some 0 else firstMatch .ignoreAsciiCase bytes label

/-- A found label occupies a whole window in the original view. -/
theorem findFoldedBound (bytes label : List Nat) (offset : Nat)
    (found : findFolded bytes label = some offset) : offset + label.length ≤ bytes.length := by
  cases label with
  | nil => simp [findFolded] at found; simp [← found]
  | cons first rest => exact firstMatchBound .ignoreAsciiCase bytes (first :: rest) offset found

/-- Use the first delimiter when present, otherwise use the fallback. -/
def afterEnd (bytes primary alternate : List Nat) : Option Nat :=
  match findFolded bytes primary with
  | some offset => some (offset + primary.length)
  | none => (findFolded bytes alternate).map (· + alternate.length)

/-- Selecting a delimiter stays within the original view and consumes its bytes. -/
theorem afterEndBound (bytes primary alternate : List Nat) (offset : Nat)
    (primaryPresent : primary ≠ []) (alternatePresent : alternate ≠ [])
    (found : afterEnd bytes primary alternate = some offset) : 0 < offset ∧ offset ≤ bytes.length := by
  cases preferred : findFolded bytes primary with
  | some start =>
    have bound := findFoldedBound bytes primary start preferred
    have width := List.length_pos_iff.mpr primaryPresent
    simp [afterEnd, preferred] at found
    omega
  | none =>
    cases fallback : findFolded bytes alternate with
    | none => simp [afterEnd, preferred, fallback] at found
    | some start =>
      have bound := findFoldedBound bytes alternate start fallback
      have width := List.length_pos_iff.mpr alternatePresent
      simp [afterEnd, preferred, fallback] at found
      omega

/-- A scanner step either skips a boundary candidate or exposes one part. -/
structure PartStep where
  /-- The next candidate offset in the original body. -/
  next : Nat
  /-- The selected original headers and content, when the part has both. -/
  views : Option (List Nat × List Nat)

/-- Extract one part's original views from the selected boundary and terminators. -/
def partStep (body boundary : List Nat) (cursor : Nat) : Option PartStep := do
  let relative ← findFolded (body.drop cursor) boundary
  let atByte := cursor + relative
  if atByte < 2 || ![45, 45].isPrefixOf (body.drop (atByte - 2)) then
    return ⟨atByte + 1, none⟩
  let after := atByte + boundary.length
  let line := body.drop after
  if [45, 45].isPrefixOf line then none else
    let lineWidth ← afterEnd line [13, 10] [10]
    let partStart := after + lineWidth
    let part := body.drop partStart
    let headerWidth ← afterEnd part [13, 10, 13, 10] [10, 10]
    let remaining := part.drop headerWidth
    let contentWidth := (findFolded remaining boundary).getD remaining.length
    return ⟨partStart, some (part.take headerWidth, remaining.take contentWidth)⟩

/-- Every successful step strictly advances the original body cursor. -/
theorem partStepAdvances (body boundary : List Nat) (cursor : Nat) (step : PartStep)
    (found : partStep body boundary cursor = some step) : cursor < step.next := by
  unfold partStep at found
  cases relative : findFolded (body.drop cursor) boundary with
  | none => simp [relative] at found
  | some start =>
    simp [relative] at found
    split at found
    · simp at found
      subst step
      change cursor < cursor + start + 1
      omega
    · split at found
      · cases found
      · cases lineAt : afterEnd (body.drop (cursor + start + boundary.length)) [13, 10] [10] with
        | none => simp [lineAt] at found
        | some width =>
          have positive := (afterEndBound _ _ _ width (by simp) (by simp) lineAt).1
          simp [lineAt] at found
          cases heads : afterEnd (body.drop (cursor + start + boundary.length + width))
              [13, 10, 13, 10] [10, 10] with
          | none => simp [heads] at found
          | some headerWidth =>
            simp [heads] at found
            subst step
            change cursor < cursor + start + boundary.length + width
            omega

/-- A decoded match has a complete bounded window after a single pass over original bytes. -/
theorem decodedWindowBound (bytes signature : List Nat)
    (matched : containsSignature .ignoreAsciiCase (decode bytes) signature = true) :
    ∃ offset, offset + signature.length ≤ bytes.length := by
  obtain ⟨_, offset, within, _⟩ := (containsSignatureExact _ _ _).mp matched
  exact ⟨offset, Nat.le_trans within (decodeFromBound bytes.length bytes)⟩

/-- Independently scan the decoded headers and content of one selected original part. -/
def matchesPart (policy : Policy) (regions : List Nat × List Nat) : Bool :=
  policy.media.any (containsSignature .ignoreAsciiCase (decode regions.1)) &&
    policy.markers.any (containsSignature .ignoreAsciiCase (decode regions.2))

/-- A match requires whole signatures in the two decoded views of the same part. -/
def PartMatch (policy : Policy) (regions : List Nat × List Nat) : Prop :=
  (∃ media, media ∈ policy.media ∧ BoundedSignature .ignoreAsciiCase (decode regions.1) media) ∧
    (∃ marker, marker ∈ policy.markers ∧ BoundedSignature .ignoreAsciiCase (decode regions.2) marker)

/-- The Boolean check implements the declared same-part predicate. -/
theorem matchesPartExact (policy : Policy) (regions : List Nat × List Nat) :
    matchesPart policy regions = true ↔ PartMatch policy regions := by
  simp [matchesPart, PartMatch, containsSignatureExact]

/-- Inspect successive original parts, stopping at the first matching part. -/
def scanParts (policy : Policy) (body boundary : List Nat) : Nat → Nat → Bool
  | 0, _ => false
  | steps + 1, cursor =>
    if cursor < body.length then
      match partStep body boundary cursor with
      | none => false
      | some part => part.views.any (matchesPart policy) || scanParts policy body boundary steps part.next
    else false

/-- The original body length gives enough cursor steps for the entire scan. -/
theorem scanPartsFuelSufficient (policy : Policy) (body boundary : List Nat)
    (steps extra cursor : Nat) (enough : body.length - cursor ≤ steps) :
    scanParts policy body boundary (steps + extra) cursor = scanParts policy body boundary steps cursor := by
  induction steps generalizing cursor with
  | zero =>
    have past : ¬ cursor < body.length := by omega
    cases extra <;> simp [scanParts, past]
  | succ steps earlier =>
    rw [Nat.succ_add]
    by_cases inside : cursor < body.length
    · cases selected : partStep body boundary cursor with
      | none => simp [scanParts, inside, selected]
      | some step =>
        have ahead := partStepAdvances body boundary cursor step selected
        simp only [scanParts, inside, ite_true, selected]
        rw [earlier _ (by omega)]
    · simp [scanParts, inside]

/-- A matching read was authorized by the current original body cursor. -/
inductive BodyMatch (policy : Policy) (body boundary : List Nat) : Nat → Nat → Prop where
  | here {steps cursor step views} : cursor < body.length → partStep body boundary cursor = some step →
      step.views = some views → PartMatch policy views → BodyMatch policy body boundary (steps + 1) cursor
  | later {steps cursor step} : cursor < body.length → partStep body boundary cursor = some step →
      BodyMatch policy body boundary steps step.next → BodyMatch policy body boundary (steps + 1) cursor

/-- The bounded walk refuses exactly when a visited original part satisfies both checks. -/
theorem scanPartsExact (policy : Policy) (body boundary : List Nat) (steps cursor : Nat) :
    scanParts policy body boundary steps cursor = true ↔ BodyMatch policy body boundary steps cursor := by
  constructor
  · induction steps generalizing cursor with
    | zero => simp [scanParts]
    | succ steps earlier =>
      intro refused
      by_cases inside : cursor < body.length
      · cases selected : partStep body boundary cursor with
        | none => simp [scanParts, inside, selected] at refused
        | some step =>
          cases regions : step.views with
          | none => exact .later inside selected (earlier _ (by simpa [scanParts, inside, selected, regions] using refused))
          | some views =>
            simp [scanParts, inside, selected, regions] at refused
            rcases refused with hit | later
            · exact .here inside selected regions ((matchesPartExact _ _).mp hit)
            · exact .later inside selected (earlier _ later)
      · simp [scanParts, inside] at refused
  · intro matched
    induction matched with
    | here inside selected regions hit =>
      simp [scanParts, inside, selected, regions, (matchesPartExact _ _).mpr hit]
    | later inside selected _ earlier => simp [scanParts, inside, selected, earlier]

/-- Extract the first boundary value from the original frame. -/
def selectedBoundary (policy : Policy) (head : List Nat) : Option (List Nat) :=
  (EdenMultipart.labelTail head policy.boundaryLabel).bind EdenMultipart.boundaryValue

/-- Read the boundary from the original frame and scan only the original body. -/
def check (policy : Policy) (head body : List Nat) : Bool :=
  foldedPrefix policy.route (EdenFormScan.formTarget head) &&
    (selectedBoundary policy head).any (fun boundary => scanParts policy body boundary body.length 0)

/-- Refusal requires the route, its boundary, and a matching original part. -/
def Match (policy : Policy) (head body : List Nat) : Prop :=
  normalized .ignoreAsciiCase policy.route <+: normalized .ignoreAsciiCase (EdenFormScan.formTarget head) ∧
    ∃ boundary, selectedBoundary policy head = some boundary ∧ BodyMatch policy body boundary body.length 0

/-- The parsed route and original part condition is equivalent to the source decision model. -/
theorem checkExact (policy : Policy) (head body : List Nat) :
    check policy head body = true ↔ Match policy head body := by
  cases selected : selectedBoundary policy head <;> simp [check, Match, selected, foldedPrefixExact, scanPartsExact]

end EdenMultipartDecoded
