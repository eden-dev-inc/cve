prelude
import EdenEarlyScan

namespace GHSA_34m4_m9fh_gqp5

/-- Pinned Rust evaluator and region selection for GHSA-34m4-m9fh-gqp5. -/
def earlyScanSourceSha256 : String := "d74ff3358cd70a35df8a12b2dbd59cda693428c083203d032082534913c9ec0f"

/-- Parameters represent the policy literals in the reviewed source. -/
def policy (lead : Nat) (continues : Nat → Bool) (limit : Nat) : EdenEarlyScan.Policy :=
  .unpairedByteLimit lead continues limit

/-- Refusal requires the selected original region and its predicate. -/
theorem refusalExact (lead : Nat) (continues : Nat → Bool) (limit : Nat) :
    EdenEarlyScan.RefusalContract (policy lead continues limit) :=
  EdenEarlyScan.refusalExact (policy lead continues limit)

/-- Refusal uses the exact original bytes supplied by the selected region. -/
theorem originalFrameRefusalExact (lead : Nat) (continues : Nat → Bool) (limit : Nat) :
    EdenEarlyScan.OriginalFrameRefusal (policy lead continues limit) :=
  EdenEarlyScan.originalFrameRefusalExact (policy lead continues limit)

/-- A selected region continues exactly on a policy miss. -/
theorem continuationExact (lead : Nat) (continues : Nat → Bool) (limit : Nat) :
    EdenEarlyScan.ContinuationContract (policy lead continues limit) :=
  EdenEarlyScan.continuationExact (policy lead continues limit)

/-- The scope gate bypasses the scanner outside the route. -/
theorem outsideScope (lead : Nat) (continues : Nat → Bool) (limit : Nat) :
    EdenEarlyScan.OutsideScopeContract (policy lead continues limit) :=
  EdenEarlyScan.outsideScope (policy lead continues limit)

/-- A completion-dependent rule waits on incomplete scoped input. -/
theorem incompleteWaits (lead : Nat) (continues : Nat → Bool) (limit : Nat) :
    EdenEarlyScan.IncompleteContract (policy lead continues limit) :=
  EdenEarlyScan.incompleteWaits (policy lead continues limit)

/-- The evaluator never chooses the edit decision. -/
theorem neverEdits (lead : Nat) (continues : Nat → Bool) (limit : Nat) :
    EdenEarlyScan.NoEdits (policy lead continues limit) :=
  EdenEarlyScan.neverEdits (policy lead continues limit)

/-- Ready headers on an incomplete request cause NeedMore before route selection. -/
theorem waitsBeforeRoute (lead : Nat) (continues : Nat → Bool) (limit : Nat) (input : EdenBodyScan.Input) (count : Nat)
    (ready : input.headers = .ready count) (incomplete : input.complete = false) :
    EdenEarlyScan.evaluate (policy lead continues limit) input = some .needMore :=
  EdenEarlyScan.completenessFirstWaits (policy lead continues limit) input count ready incomplete rfl

/-- A matching complete frame refuses even when the body is unavailable. -/
theorem frameRefusesBeforeBody (lead : Nat) (continues : Nat → Bool) (limit count : Nat)
    (input : EdenBodyScan.Input) (ready : input.headers = .ready count)
    (complete : input.complete = true)
    (matched : EdenScanLimits.UnpairedMatch lead continues limit input.head) :
    EdenEarlyScan.evaluate (policy lead continues limit) input = some .refuse :=
  EdenEarlyScan.frameLimitRefuses lead continues limit count input ready complete matched

end GHSA_34m4_m9fh_gqp5
