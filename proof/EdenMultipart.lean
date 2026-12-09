prelude
import EdenEarlyScan

/-! Bounded original-region parser for the multipart field guards. -/

namespace EdenMultipart

open EdenBodyScan (containsSignature)
open EdenEarlyScan (firstMatch firstMatchBound)

/-- Byte labels and delimiters taken from the reviewed guard. -/
structure Policy where
  /-- Label that selects the content-type value in the original frame. -/
  contentLabel : List Nat
  /-- Media marker required within that value. -/
  media : List Nat
  /-- Label that precedes the boundary value. -/
  boundaryLabel : List Nat
  /-- Label that precedes a candidate field name in a part header. -/
  fieldLabel : List Nat
  /-- Complete field name selected by the policy. -/
  fieldName : List Nat
  /-- Required bytes preceding a non-initial boundary occurrence. -/
  separator : List Nat
  /-- First-choice part header terminator. -/
  primaryEnd : List Nat
  /-- Fallback when the first-choice terminator is absent. -/
  alternateEnd : List Nat

/-- Locate the suffix just after a complete case-insensitive label. -/
def labelTail (bytes label : List Nat) : Option (List Nat) :=
  (firstMatch .ignoreAsciiCase bytes label).map fun offset => bytes.drop (offset + label.length)

/-- Read the quoted or unquoted boundary from an original field suffix. -/
def boundaryValue (rest : List Nat) : Option (List Nat) :=
  if rest.head? == some 34 then
    let quoted := rest.drop 1
    if quoted.contains 34 then some (quoted.takeWhile (· != 34)) else none
  else
    some (rest.takeWhile (fun byte => byte != 59 && byte != 13 && byte != 10 && byte != 32))

/-- Extract a boundary after the complete label in the original content-type value. -/
def readBoundary (policy : Policy) (value : List Nat) : Option (List Nat) :=
  (labelTail value policy.boundaryLabel).bind boundaryValue

/-- Check candidate field labels in order within the selected part header bytes. -/
def carriesField (policy : Policy) : Nat → List Nat → Bool
  | 0, _ => false
  | fuel + 1, region =>
    match labelTail region policy.fieldLabel with
    | none => false
    | some tail =>
      let value := if tail.head? == some 34 || tail.head? == some 39 then tail.drop 1 else tail
      if value.length < policy.fieldName.length then false
      else if policy.fieldName.isPrefixOf value then
        match (value.drop policy.fieldName.length).head? with
        | none => true
        | some byte => [34, 39, 13, 10, 59, 61].contains byte
      else carriesField policy fuel tail

/-- Select the part header bytes using the guard's terminator precedence. -/
def partHeaders (policy : Policy) (suffix : List Nat) : List Nat :=
  match firstMatch .exact suffix policy.primaryEnd with
  | some offset => suffix.take offset
  | none =>
    match firstMatch .exact suffix policy.alternateEnd with
    | some offset => suffix.take offset
    | none => suffix

/-- The selected header bytes do not extend beyond the part suffix. -/
theorem partHeadersBound (policy : Policy) (suffix : List Nat) :
    (partHeaders policy suffix).length ≤ suffix.length := by
  cases primary : firstMatch .exact suffix policy.primaryEnd <;>
    cases alternate : firstMatch .exact suffix policy.alternateEnd <;>
      simp [partHeaders, primary, alternate] <;> exact Nat.min_le_right _ _

/-- Advancing after an exact match stays inside the original body. -/
theorem nextBoundaryBound (body boundary : List Nat) (cursor relative : Nat)
    (valid : cursor ≤ body.length)
    (found : firstMatch .exact (body.drop cursor) boundary = some relative) :
    cursor + relative + boundary.length ≤ body.length := by
  have bounded := firstMatchBound .exact (body.drop cursor) boundary relative found
  simp only [List.length_drop] at bounded
  omega

/-- A matched boundary consumes at least one original byte before the next iteration. -/
theorem nextBoundaryAdvances (body boundary : List Nat) (cursor relative : Nat)
    (found : firstMatch .exact (body.drop cursor) boundary = some relative) :
    cursor < cursor + relative + boundary.length := by
  cases boundary with
  | nil => simp [firstMatch, EdenBodyScan.normalized] at found
  | cons first rest =>
    simp only [List.length_cons]
    omega

/-- Scan exact boundary occurrences in order and inspect only their part headers. -/
def scanParts (policy : Policy) (body boundary : List Nat) : Nat → Nat → Bool
  | 0, _ => false
  | fuel + 1, cursor =>
    match firstMatch .exact (body.drop cursor) boundary with
    | none => false
    | some relative =>
      let offset := cursor + relative
      let validStart := offset == 0 ||
        (decide (policy.separator.length ≤ offset) &&
          policy.separator.isPrefixOf (body.drop (offset - policy.separator.length)))
      let next := offset + boundary.length
      let region := partHeaders policy (body.drop next)
      if validStart && carriesField policy region.length region then true
      else scanParts policy body boundary fuel next

/-- The original frame determines the media and boundary before the body scan. -/
def check (policy : Policy) (head body : List Nat) : Bool :=
  match labelTail head policy.contentLabel with
  | none => false
  | some tail =>
    let value := tail.takeWhile (fun byte => byte != 13 && byte != 10)
    if containsSignature .ignoreAsciiCase value policy.media then
      match readBoundary policy value with
      | none => false
      | some boundary => scanParts policy body boundary body.length 0
    else false

end EdenMultipart
