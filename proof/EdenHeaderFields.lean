prelude
import EdenHeaderScan

/-! Bounded field inspection within the original arrived HTTP message. -/

namespace EdenHeaderFields

open EdenBodyScan (normalized)
open EdenHeaderScan (equalFolded headerValue nextLine nextLineShorter)

/-- Read the first matching LF-delimited field, preserving empty values. -/
def lineValue (name original : List Nat) : Option (List Nat) :=
  let line := if original.getLast? == some 13 then original.dropLast else original
  let tail := line.drop name.length
  if line.length > name.length + 1 &&
      normalized .ignoreAsciiCase (line.take name.length) == name && tail.head? == some 58 then
    some (headerValue tail)
  else none

/-- Search the original frame using the guard's line boundary and first-match order. -/
def frameField (name frame : List Nat) : Option (List Nat) :=
  (frame.splitOn 10).findSome? (lineValue name)

/-- Keep the hostname bytes before a port or line ending. -/
def hostName (value : List Nat) : List Nat :=
  value.takeWhile (fun byte => byte != 58 && byte != 13 && byte != 10)

/-- In an origin value, begin after the first scheme delimiter when one exists. -/
def originHost (value : List Nat) : List Nat :=
  match (List.range (value.length + 1 - 3)).find?
      (fun offset => [58, 47, 47].isPrefixOf (value.drop offset)) with
  | none => value
  | some offset =>
    (value.drop (offset + 3)).takeWhile
      (fun byte => byte != 47 && byte != 58 && byte != 13 && byte != 10)

/-- Origin comparison reads only the original field value. -/
theorem originHostBound (value : List Nat) : (originHost value).length ≤ value.length := by
  unfold originHost
  split
  · exact Nat.le_refl _
  · rename_i offset _
    let rest := value.drop (offset + 3)
    have leading : rest.takeWhile (fun byte => byte != 47 && byte != 58 && byte != 13 && byte != 10) <+: rest := by
      simp [List.takeWhile_prefix]
    exact Nat.le_trans leading.length_le (by simp [rest])

/-- Host comparison uses a prefix of the name and port field. -/
theorem hostNamePrefix (value : List Nat) : hostName value <+: value := by
  simp [hostName, List.takeWhile_prefix]

/-- Continue on an absent or empty origin. Otherwise both original hosts must agree. -/
def originCheck (originName hostField frame : List Nat) : Bool :=
  match frameField originName frame with
  | none => false
  | some origin =>
    if origin.isEmpty then false
    else match frameField hostField frame with
      | none => true
      | some host => host.isEmpty || !equalFolded (originHost origin) (hostName host)

/-- Refusal requires an original origin and the absence of an agreeing host. -/
def OriginMismatch (originName hostField frame : List Nat) : Prop :=
  ∃ origin, frameField originName frame = some origin ∧ origin ≠ [] ∧
    ¬ ∃ host, frameField hostField frame = some host ∧ host ≠ [] ∧
      equalFolded (originHost origin) (hostName host) = true

/-- The executable comparison agrees with the original-field condition. -/
theorem originCheckExact (originName hostField frame : List Nat) :
    originCheck originName hostField frame = true ↔ OriginMismatch originName hostField frame := by
  cases suppliedOrigin : frameField originName frame with
  | none => simp [originCheck, OriginMismatch, suppliedOrigin]
  | some origin =>
    cases origin with
    | nil => simp [originCheck, OriginMismatch, suppliedOrigin]
    | cons first rest =>
      cases suppliedHost : frameField hostField frame with
      | none => simp [originCheck, OriginMismatch, suppliedOrigin, suppliedHost]
      | some host =>
        cases host <;> simp [originCheck, OriginMismatch, suppliedOrigin, suppliedHost]

/-- Inspect the suffix at the first colon or carriage return on the current line. -/
def fieldTail (bytes : List Nat) : List Nat :=
  bytes.dropWhile (fun byte => byte != 58 && byte != 13)

/-- The current value can be oversized only if the scanner reached a colon. -/
def currentTooLong (limit : Nat) (tail : List Nat) : Bool :=
  tail.head? == some 58 && decide (limit < (headerValue tail).length)

/-- Check each field value before advancing to the next CRLF. -/
def anyOverlongFrom (limit : Nat) : Nat → List Nat → Bool
  | 0, _ => false
  | steps + 1, bytes =>
    if bytes.isEmpty then false
    else
      let tail := fieldTail bytes
      currentTooLong limit tail || anyOverlongFrom limit steps (nextLine tail)

/-- The original header slice supplies sufficient fuel for the scan. -/
def anyOverlong (limit : Nat) (bytes : List Nat) : Bool :=
  anyOverlongFrom limit bytes.length bytes

/-- A nonempty view advances past at least one original byte. -/
theorem fieldTailAdvances (bytes : List Nat) (nonempty : bytes ≠ []) :
    (nextLine (fieldTail bytes)).length < bytes.length := by
  cases found : fieldTail bytes with
  | nil =>
    cases bytes <;> simp [nextLine] at *
  | cons first rest =>
    have tailBound : (fieldTail bytes).length ≤ bytes.length := by
      let eligible := fun byte : Nat => byte != 58 && byte != 13
      have length := congrArg List.length (List.takeWhile_append_dropWhile (l := bytes) (p := eligible))
      simp only [List.length_append] at length
      change (bytes.dropWhile eligible).length ≤ bytes.length
      omega
    rw [found] at tailBound
    exact Nat.lt_of_lt_of_le (nextLineShorter (first :: rest) (by simp)) tailBound

/-- The result is stable once the budget covers all original bytes. -/
theorem anyOverlongFuelSufficient (limit steps extra : Nat) (bytes : List Nat)
    (enough : bytes.length ≤ steps) :
    anyOverlongFrom limit (steps + extra) bytes = anyOverlongFrom limit steps bytes := by
  induction steps generalizing bytes with
  | zero =>
    have empty : bytes = [] := List.length_eq_zero_iff.mp (by omega)
    subst bytes
    cases extra <;> rfl
  | succ steps earlier =>
    rw [Nat.succ_add]
    by_cases empty : bytes = []
    · simp [empty, anyOverlongFrom]
    · have progress := fieldTailAdvances bytes empty
      have remaining : (nextLine (fieldTail bytes)).length ≤ steps := by omega
      simp only [anyOverlongFrom, List.isEmpty_iff, empty, ite_false]
      rw [earlier _ remaining]

/-- A rejection witnesses an overlong value in one visited original line. -/
inductive Overlong (limit : Nat) : Nat → List Nat → Prop where
  | here {steps bytes} : bytes ≠ [] → (fieldTail bytes).head? = some 58 →
      limit < (headerValue (fieldTail bytes)).length → Overlong limit (steps + 1) bytes
  | later {steps bytes} : bytes ≠ [] → Overlong limit steps (nextLine (fieldTail bytes)) →
      Overlong limit (steps + 1) bytes

/-- The length refusal requires a complete visited value above the bound. -/
theorem anyOverlongExact (limit steps : Nat) (bytes : List Nat) :
    anyOverlongFrom limit steps bytes = true ↔ Overlong limit steps bytes := by
  constructor
  · induction steps generalizing bytes with
    | zero => simp [anyOverlongFrom]
    | succ steps earlier =>
      intro refused
      by_cases empty : bytes = []
      · simp [empty, anyOverlongFrom] at refused
      · simp [anyOverlongFrom, empty, currentTooLong] at refused
        rcases refused with ⟨colon, long⟩ | later
        · exact .here empty colon long
        · exact .later empty (earlier _ later)
  · intro refused
    induction refused with
    | here nonempty colon long => simp [anyOverlongFrom, currentTooLong, nonempty, colon, long]
    | later nonempty _ earlier => simp [anyOverlongFrom, nonempty, earlier]

end EdenHeaderFields
