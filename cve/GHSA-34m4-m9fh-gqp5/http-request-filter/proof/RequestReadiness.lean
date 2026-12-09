prelude
import EdenRequestReadiness

namespace GHSA_34m4_m9fh_gqp5

/-- Pinned evaluator GHSA-34m4-m9fh-gqp5 and its observed readiness checks. -/
def source : EdenRequestReadiness.Source := ⟨"d74ff3358cd70a35df8a12b2dbd59cda693428c083203d032082534913c9ec0f", true⟩

/-- Readiness contract for this patch's evaluator. -/
theorem requestReadiness : EdenRequestReadiness.ReadinessHolds source :=
  EdenRequestReadiness.readiness source

end GHSA_34m4_m9fh_gqp5
