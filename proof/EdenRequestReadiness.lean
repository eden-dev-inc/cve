prelude
import Init

/-! Readiness before an HTTP remediation guard reaches its request policy. -/

namespace EdenRequestReadiness

/-- The three outcomes exposed by the SDK header count observation. -/
inductive Headers where
  | unavailable
  | pending
  | ready (count : Nat)

/-- The observable action at the end of the readiness prefix. -/
inductive Action where
  | fail
  | wait
  | runPolicy

/-- The source identity and whether the guard waits for a complete message
    immediately after the header count, before examining request content. -/
structure Source where
  sha256 : String
  checksCompleteness : Bool

/-- Project the entrypoint up to the first request-policy operation. -/
def step (source : Source) (headers : Headers) (complete : Bool) : Action :=
  match headers with
  | .unavailable => .fail
  | .pending => .wait
  | .ready _ =>
    if source.checksCompleteness && !complete then .wait else .runPolicy

/-- The policy is unreachable with unready headers. If the guard checks
    message completeness here, entering the policy also requires completion. -/
def ReadinessHolds (source : Source) : Prop :=
  (∀ complete, step source .unavailable complete = .fail) ∧
  (∀ complete, step source .pending complete = .wait) ∧
  (∀ count, step source (.ready count) true = .runPolicy) ∧
  (∀ count, step source (.ready count) false =
    if source.checksCompleteness then .wait else .runPolicy)

/-- Every recognized source prefix meets the readiness contract. -/
theorem readiness (source : Source) : ReadinessHolds source := by
  cases source with
  | mk digest checksCompleteness =>
    cases checksCompleteness <;> exact ⟨fun _ => rfl, fun _ => rfl, fun _ => rfl, fun _ => rfl⟩

end EdenRequestReadiness
