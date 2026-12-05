prelude
import EdenDecodedScan

/-! Bounds for byte runs and nesting in a single original region. -/

namespace EdenScanLimits

/-- The declared policy selects one contiguous run and checks its final byte and length. -/
structure RunPolicy where
  /-- Bytes that belong to the run. -/
  accepts : Nat → Bool
  /-- The run length must include at least this many bytes. -/
  minimum : Nat
  /-- Size of the complete groups used for the tail calculation. -/
  groupWidth : Nat
  /-- Tail lengths that can trigger a refusal. -/
  tails : List Nat
  /-- Classify the final byte of a candidate run. -/
  finalByte : Nat → Bool

/-- Test the whole run's length and its final byte. -/
def badRun (rules : RunPolicy) (run : List Nat) : Bool :=
  decide (rules.minimum ≤ run.length) && rules.tails.contains (run.length % rules.groupWidth) &&
    run.getLast?.any rules.finalByte

/-- A candidate run consists of the first accepted byte and its contiguous suffix. -/
def runAt (rules : RunPolicy) (first : Nat) (rest : List Nat) : List Nat :=
  first :: rest.takeWhile rules.accepts

/-- The candidate stays within its selected original suffix. -/
theorem runAtPrefix (rules : RunPolicy) (first : Nat) (rest : List Nat) :
    runAt rules first rest <+: first :: rest := by
  have leading : rest.takeWhile rules.accepts <+: rest := by simp [List.takeWhile_prefix]
  obtain ⟨remaining, same⟩ := leading
  exact ⟨remaining, congrArg (List.cons first) same⟩

/-- Inspect complete runs, consuming the original bytes once in their original order. -/
def scanRunsFrom (rules : RunPolicy) : Nat → List Nat → Bool
  | 0, _ | _ + 1, [] => false
  | steps + 1, first :: rest =>
    if rules.accepts first then
      badRun rules (runAt rules first rest) || scanRunsFrom rules steps (rest.dropWhile rules.accepts)
    else scanRunsFrom rules steps rest

/-- A witness follows accepted runs and the intervening separator bytes. -/
inductive RunMatch (rules : RunPolicy) : Nat → List Nat → Prop where
  | here {steps first rest} : rules.accepts first = true → badRun rules (runAt rules first rest) = true →
      RunMatch rules (steps + 1) (first :: rest)
  | later {steps first rest} : rules.accepts first = true →
      RunMatch rules steps (rest.dropWhile rules.accepts) → RunMatch rules (steps + 1) (first :: rest)
  | separator {steps first rest} : rules.accepts first = false → RunMatch rules steps rest →
      RunMatch rules (steps + 1) (first :: rest)

/-- A positive result has a complete run witness in its original view. -/
theorem scanRunsExact (rules : RunPolicy) (steps : Nat) (bytes : List Nat) :
    scanRunsFrom rules steps bytes = true ↔ RunMatch rules steps bytes := by
  constructor
  · induction steps generalizing bytes with
    | zero => simp [scanRunsFrom]
    | succ steps earlier =>
      cases bytes with
      | nil => simp [scanRunsFrom]
      | cons first rest =>
        intro refused
        cases accepted : rules.accepts first with
        | false => exact .separator accepted (earlier _ (by simpa [scanRunsFrom, accepted] using refused))
        | true =>
          simp [scanRunsFrom, accepted] at refused
          rcases refused with hit | later
          · exact .here accepted hit
          · exact .later accepted (earlier _ later)
  · intro matched
    induction matched with
    | here accepted hit => simp [scanRunsFrom, accepted, hit]
    | later accepted _ earlier => simp [scanRunsFrom, accepted, earlier]
    | separator rejected _ earlier => simp [scanRunsFrom, rejected, earlier]

/-- A completed run leaves a suffix of the bytes after its first symbol. -/
theorem dropRunBound (rules : RunPolicy) (bytes : List Nat) :
    (bytes.dropWhile rules.accepts).length ≤ bytes.length := by
  have parts := congrArg List.length (List.takeWhile_append_dropWhile (l := bytes) (p := rules.accepts))
  simp only [List.length_append] at parts
  omega

/-- The original byte count bounds the complete run inspection. -/
theorem runFuelSufficient (rules : RunPolicy) (steps extra : Nat) (bytes : List Nat)
    (enough : bytes.length ≤ steps) :
    scanRunsFrom rules (steps + extra) bytes = scanRunsFrom rules steps bytes := by
  induction steps generalizing bytes with
  | zero =>
    have empty : bytes = [] := List.length_eq_zero_iff.mp (by omega)
    subst bytes
    cases extra <;> rfl
  | succ steps earlier =>
    rw [Nat.succ_add]
    cases bytes with
    | nil => rfl
    | cons first rest =>
      have fuelRest : rest.length ≤ steps := by simpa using enough
      have fuelAfterRun := Nat.le_trans (dropRunBound rules rest) fuelRest
      cases accepted : rules.accepts first <;>
        simp [scanRunsFrom, accepted, earlier _ fuelRest, earlier _ fuelAfterRun]

/-- Open one level, close an existing level, or leave the level unchanged. -/
def nestingStep (depth byte : Nat) : Nat :=
  if byte == 123 then depth + 1 else if byte == 125 then depth - 1 else depth

/-- Find the maximum depth reached while visiting every byte of the original body. -/
def peakFrom (depth : Nat) : List Nat → Nat
  | [] => depth
  | first :: rest => max depth (peakFrom (nestingStep depth first) rest)

/-- The peak exceeds the cap only if one of the visited depths does. -/
def ReachesAbove (limit depth : Nat) : List Nat → Prop
  | [] => limit < depth
  | first :: rest => limit < depth ∨ ReachesAbove limit (nestingStep depth first) rest

/-- The representation of the peak agrees with the visited depth at every step. -/
theorem peakFromExact (limit depth : Nat) (bytes : List Nat) :
    limit < peakFrom depth bytes ↔ ReachesAbove limit depth bytes := by
  induction bytes generalizing depth with
  | nil => rfl
  | cons first rest earlier =>
    rw [peakFrom, ReachesAbove, ← earlier]
    by_cases shallower : depth ≤ peakFrom (nestingStep depth first) rest
    · rw [Nat.max_eq_right shallower]
      omega
    · rw [Nat.max_eq_left (by omega)]
      omega

/-- Each input byte increases the depth by at most one. -/
theorem nestingStepBound (depth byte : Nat) : nestingStep depth byte ≤ depth + 1 := by
  unfold nestingStep
  split <;> (try split) <;> omega

/-- The maximum is bounded by the initial depth and the original body length. -/
theorem peakFromBound (depth : Nat) (bytes : List Nat) : peakFrom depth bytes ≤ depth + bytes.length := by
  induction bytes generalizing depth with
  | nil => simp [peakFrom]
  | cons first rest earlier =>
    have maxTail := earlier (nestingStep depth first)
    have one := nestingStepBound depth first
    simp [peakFrom]
    omega

/-- Count unmatched lead bytes while respecting a paired continuation byte. -/
def countUnpaired (lead : Nat) (continues : Nat → Bool) : Bool → List Nat → Nat
  | pending, [] => if pending then 1 else 0
  | pending, byte :: rest =>
    if pending && continues byte then countUnpaired lead continues false rest
    else
      (if pending then 1 else 0) + countUnpaired lead continues (byte == lead) rest

/-- Every count comes from a supplied original byte or the one pending lead. -/
theorem countUnpairedBound (lead : Nat) (continues : Nat → Bool) (pending : Bool) (bytes : List Nat) :
    countUnpaired lead continues pending bytes ≤ bytes.length + (if pending then 1 else 0) := by
  induction bytes generalizing pending with
  | nil => simp [countUnpaired]
  | cons byte rest earlier =>
    have clear := earlier false
    have set := earlier true
    by_cases same : byte = lead
    · subst byte
      cases pending <;> cases continuation : continues lead <;>
        simp [countUnpaired, continuation] at * <;> omega
    · have marked : (byte == lead) = false := by
        cases choice : (byte == lead) <;> simp_all
      cases pending <;> cases continuation : continues byte <;>
        simp [countUnpaired, continuation, marked] at * <;> omega

/-- Inspect the raw and once-decoded original views independently. -/
def unpairedCheck (lead : Nat) (continues : Nat → Bool) (limit : Nat) (bytes : List Nat) : Bool :=
  decide (limit ≤ countUnpaired lead continues false bytes) ||
    decide (limit ≤ countUnpaired lead continues false (EdenDecodedScan.decode bytes))

/-- Refusal requires the threshold in either the raw or decoded byte view. -/
def UnpairedMatch (lead : Nat) (continues : Nat → Bool) (limit : Nat) (bytes : List Nat) : Prop :=
  limit ≤ countUnpaired lead continues false bytes ∨
    limit ≤ countUnpaired lead continues false (EdenDecodedScan.decode bytes)

/-- The raw and decoded checks implement the independent threshold conditions. -/
theorem unpairedCheckExact (lead : Nat) (continues : Nat → Bool) (limit : Nat) (bytes : List Nat) :
    unpairedCheck lead continues limit bytes = true ↔ UnpairedMatch lead continues limit bytes := by
  simp [unpairedCheck, UnpairedMatch]

end EdenScanLimits
