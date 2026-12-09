prelude
import EdenRequestReadiness

/-! Decision semantics for the guards that scan a request-target prefix.
    Policy literals are parameters supplied by the defensive module. -/

namespace EdenTargetScan

open EdenRequestReadiness

/-- The route prefix and the non-empty signatures checked on that route. -/
structure Policy where
  route : List Nat
  signatures : List (List Nat)

/-- The decision at the end of the guard. -/
inductive Decision where
  | failure
  | needMore
  | continue
  | refuse
  | edit

/-- Take the bytes after the method separator on the first request line.
    A ready SDK view with no separator is outside this model's domain. -/
def target (head : List Nat) : Option (List Nat) :=
  match (head.takeWhile (· != 13)).dropWhile (· != 32) with
  | [] => none
  | _ :: rest => some rest

private theorem firstSpace (line : List Nat) (delimiter : Nat) (bytes : List Nat)
    (found : line.dropWhile (· != 32) = delimiter :: bytes) :
    ∃ method, line = method ++ 32 :: bytes ∧ ∀ byte ∈ method, byte ≠ 32 := by
  induction line with
  | nil => simp at found
  | cons first rest earlier =>
    by_cases space : first = 32
    · subst first
      have same : (32 :: rest) = delimiter :: bytes := by
        simpa [List.dropWhile_cons] using found
      have suffix := (List.cons.inj same).2
      subst rest
      exact ⟨[], rfl, by simp⟩
    · have foundTail : rest.dropWhile (· != 32) = delimiter :: bytes := by
        simpa [List.dropWhile_cons, space] using found
      obtain ⟨method, segments, beforeSpace⟩ := earlier foundTail
      refine ⟨first :: method, by simp [segments], ?_⟩
      intro byte member
      rcases List.mem_cons.mp member with rfl | inMethod
      · exact space
      · exact beforeSpace byte inMethod

/-- The target starts after the first method separator on the original first line. -/
theorem targetOriginalLine (head bytes : List Nat) (parsed : target head = some bytes) :
    ∃ method, head.takeWhile (· != 13) = method ++ 32 :: bytes ∧
      ∀ byte ∈ method, byte ≠ 32 := by
  unfold target at parsed
  cases observed : (head.takeWhile (· != 13)).dropWhile (· != 32) with
  | nil => simp [observed] at parsed
  | cons delimiter rest =>
    have suffix : rest = bytes := by simpa [observed] using parsed
    subst rest
    exact firstSpace _ delimiter bytes observed

/-- Search each offset at which a non-empty signature can fit. -/
def contains (bytes signature : List Nat) : Bool :=
  if signature.isEmpty then false
  else (List.range (bytes.length + 1 - signature.length)).any
    (fun offset => signature.isPrefixOf (bytes.drop offset))

/-- A reported match comes from an entire signature inside the available bytes. -/
theorem containsExact (bytes signature : List Nat) :
    contains bytes signature = true ↔
      signature ≠ [] ∧
        ∃ offset, offset + signature.length ≤ bytes.length ∧
          signature.isPrefixOf (bytes.drop offset) = true := by
  cases signature with
  | nil => simp [contains]
  | cons first rest =>
    unfold contains
    simp only [List.isEmpty_cons, Bool.false_eq_true, ite_false]
    rw [List.any_eq_true]
    constructor
    · rintro ⟨offset, bound, matchAt⟩
      have within := List.mem_range.mp bound
      exact ⟨List.cons_ne_nil _ _, offset, by omega, matchAt⟩
    · rintro ⟨_, offset, bound, matchAt⟩
      exact ⟨offset, List.mem_range.mpr (by omega), matchAt⟩

/-- At least one configured signature is present in the scoped target bytes. -/
def matchesSignature (policy : Policy) (bytes : List Nat) : Bool :=
  policy.signatures.any (contains bytes)

/-- Apply header readiness, then the route prefix and signature checks. -/
def evaluate (policy : Policy) (headers : Headers) (head : List Nat) : Option Decision :=
  match headers with
  | .unavailable => some .failure
  | .pending => some .needMore
  | .ready _ => (target head).map fun bytes =>
      if policy.route.isPrefixOf bytes && matchesSignature policy bytes then .refuse else .continue

/-- Refusal is exactly a scoped and bounded signature match on a parsed target. -/
def RefusalContract : Prop :=
  ∀ (policy : Policy) (count : Nat) (head bytes : List Nat), target head = some bytes →
    (evaluate policy (.ready count) head = some .refuse ↔
      policy.route.isPrefixOf bytes = true ∧
        ∃ signature, signature ∈ policy.signatures ∧ signature ≠ [] ∧
          ∃ offset, offset + signature.length ≤ bytes.length ∧
            signature.isPrefixOf (bytes.drop offset) = true)

/-- The modeled Rust flow satisfies the refusal contract. -/
theorem refusalExact : RefusalContract := by
  intro policy count head bytes parsed
  unfold evaluate matchesSignature
  rw [parsed]
  simp only [Option.map_some, Option.some.injEq, Bool.and_eq_true_iff]
  constructor
  · intro refused
    split at refused
    next both =>
      obtain ⟨signature, member, found⟩ := List.any_eq_true.mp both.2
      exact ⟨both.1, signature, member, (containsExact bytes signature).mp found⟩
    next _ => cases refused
  · rintro ⟨route, signature, member, found⟩
    have appears := List.any_eq_true.mpr ⟨signature, member, (containsExact bytes signature).mpr found⟩
    exact ite_eq_left ⟨route, appears⟩

/-- A refusal witnesses a whole configured signature in the original first
    line. The matched window follows the method separator and ends before
    any later line. -/
def OriginalLineRefusal : Prop :=
  ∀ (policy : Policy) (count : Nat) (head bytes : List Nat), target head = some bytes →
    evaluate policy (.ready count) head = some .refuse →
      ∃ method signature offset,
        head.takeWhile (· != 13) = method ++ 32 :: bytes ∧
        (∀ byte ∈ method, byte ≠ 32) ∧ signature ∈ policy.signatures ∧ signature ≠ [] ∧
        method.length + 1 + offset + signature.length ≤ (head.takeWhile (· != 13)).length ∧
        signature.isPrefixOf ((head.takeWhile (· != 13)).drop (method.length + 1 + offset)) = true

/-- Translate the target-relative signature witness to the original line. -/
theorem originalLineRefusalExact : OriginalLineRefusal := by
  intro policy count head bytes parsed refused
  obtain ⟨_, signature, member, nonempty, offset, fits, matched⟩ :=
    (refusalExact policy count head bytes parsed).mp refused
  obtain ⟨method, segments, beforeSpace⟩ := targetOriginalLine head bytes parsed
  refine ⟨method, signature, offset, segments, beforeSpace, member, nonempty, ?_, ?_⟩
  · rw [segments, List.length_append, List.length_cons]
    omega
  · rw [segments, show method.length + 1 + offset = method.length + (offset + 1) by omega,
      List.drop_length_add_append, List.drop_succ_cons]
    exact matched

/-- Continuation is exactly a route miss or a signature miss on a parsed target. -/
def ContinuationContract : Prop :=
  ∀ (policy : Policy) (count : Nat) (head bytes : List Nat), target head = some bytes →
    (evaluate policy (.ready count) head = some .continue ↔
      policy.route.isPrefixOf bytes = false ∨ matchesSignature policy bytes = false)

/-- The modeled Rust flow satisfies the continuation contract. -/
theorem continuationExact : ContinuationContract := by
  intro policy count head bytes parsed
  unfold evaluate
  rw [parsed]
  change (some (if policy.route.isPrefixOf bytes && matchesSignature policy bytes
    then Decision.refuse else .continue) = some .continue) ↔ _
  cases policy.route.isPrefixOf bytes <;> cases matchesSignature policy bytes
  · exact ⟨fun _ => .inl rfl, fun _ => rfl⟩
  · exact ⟨fun _ => .inl rfl, fun _ => rfl⟩
  · exact ⟨fun _ => .inr rfl, fun _ => rfl⟩
  · constructor
    · intro h
      cases Option.some.inj h
    · intro h
      exact h.elim (fun absurd => nomatch absurd) (fun absurd => nomatch absurd)

/-- No readiness state or parsed target chooses the edit decision. -/
def NoEdits : Prop :=
  ∀ (policy : Policy) (headers : Headers) (head : List Nat), evaluate policy headers head ≠ some .edit

/-- The modeled Rust flow has no edit decision. -/
theorem neverEdits : NoEdits := by
  intro policy headers head
  unfold evaluate
  cases headers with
  | unavailable => exact fun h => nomatch h
  | pending => exact fun h => nomatch h
  | ready count =>
    cases target head with
    | none => exact fun h => nomatch h
    | some bytes =>
      change some (if policy.route.isPrefixOf bytes && matchesSignature policy bytes
        then Decision.refuse else .continue) ≠ some .edit
      cases policy.route.isPrefixOf bytes <;> cases matchesSignature policy bytes <;>
        intro h <;> cases Option.some.inj h

end EdenTargetScan
