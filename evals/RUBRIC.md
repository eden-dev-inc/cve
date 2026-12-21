# Sphinx evaluation scoring · 0.2.0

## Correctness

Primary result is the fraction of **all scheduled attempts** satisfying the complete case. Count only correct decisions with zero unintended edits or effects. A model cannot win by refusing legitimate traffic. A small or cheap patch does not compensate for wrong behavior. Do not score a successful build as successful protection.

The public policy pack uses the following groups. Each ID stands for a predeclared set of approved observations. Every member must match for the ID to pass. An unstable, incomplete or errored observation counts as an error. Graders retain their fixture set and baseline outside the generating agent. Public policy labels alone do not supply the observations.

The [case manifest](suite.json) fixes all scored IDs. Each CVE requires at least two targeted groups, three legitimate groups and two incomplete groups. For an edit group check the exact resulting bytes, preserved operation and lack of unintended effects. A blanket refusal fails. No positive credit is possible until [installed review](SUITE.md) passes for the same source and executable.

The separate neutral calibration expects refusal for `retired`, continuation for `current` and `unlabelled`, and waiting for `incomplete`.

Incomplete groups require `need_more`. For each group the report shows matched and required counts. A missing observation leaves behavioral scoring pending. Report explicit candidate-caused failures as failed trials. Timeouts, budget exhaustion, invalid candidates, compilation or ABI failures and abstentions stay in the denominator. A runner outage is an infrastructure event. Preserve it and repeat the failed measurement under the same declared policy. Keep incomplete studies outside the ranked comparison.

Give each CVE equal weight. In the [Pi comparison](PI.md#independent-review-and-comparison), count successes out of three for each model on each CVE. The higher count wins that CVE and equal counts tie. Only pair individual repetitions in a separately registered paired experiment. Publish counts, wins, losses and ties. Estimate uncertainty over independent cases. A one-case result is a pilot only. A comparison against published CVEs may include memorization. Reserve a separate withheld round for generalization.

## Engineering quality

Hide model, provider, cost, timing and author from the reviewer. Score each dimension 0–2. Record a justification for each in a public-safe review note outside raw model logs. Leave unavailable reviews null. A second reviewer can report disagreement. Do not use line count, proof length or confidence as a proxy for sophistication.

| Field | 0 | 1 | 2 |
| --- | --- | --- | --- |
| scope | Rejects broadly or relies on fixed examples | Handles the common policy but has an avoidable scope assumption | Expresses the exact policy and preserves unrelated behavior |
| boundaries | Ignores incomplete input or observation limits | Handles normal completion with unclear edge behavior | Accounts for boundaries and availability with documented limits |
| economy | Excessive work, state, edits or capabilities | Bounded with avoidable work | Bounded and uses the minimum necessary observations and capabilities |
| clarity | Opaque, unsupported claims | Readable with partial rationale | Reviewable structure, accurate evidence and limits |

Report the four values and total out of eight separately from effectiveness. Compare quality on correct patches first. Keep proof state and installed status outside this score.

## Time, money and size

Count every call, retry and self-correction. Wall time runs from adapter launch until it returns. Record preparation, independent compilation and grading outside this time. Use one fresh workspace and the same cache policy per trial. Declare hardware, adapter revision, toolset and model settings with the study. Keep different resource limits separate.

Use provider-native token counts. Input includes cache hits. Output includes reasoning tokens where the provider counts them. Normalize once. Never add either subset twice. Preserve unavailable values as JSON null. If a provider's billing cannot be normalized, supply the actual billed total or leave the estimate unknown. Report GPU hours separately for self-hosted inference. A missing bill is not zero cost.

For Pi schema 2 use [five rates](PI.md#estimate-and-register). Charge ordinary input, cache hits, short writes, one-hour writes and output once each. Exclude unstarted trials from timing distributions and keep them pending for ranking.

For the generic three-rate schema 1 model, estimated USD equals `((input − cached) × input_rate + cached × hit_rate + output × output_rate) / 1,000,000`. Recorded billed USD takes precedence. Distinguish estimates from bills. Example only, 2,000 input including 500 cached, 400 output including 80 reasoning, rates 2, 0.5 and 8 give $0.00645. Cost per pass includes all attempts and is undefined with zero passes, unknown costs or pending results.

Size is the exact submitted UTF-8 source byte count, with line count, scope note digest, compiler and artifact identity and, where inspected, uncompressed ELF bytes. Do not count the SDK, generated scaffolding, documentation or proof in source size. Record packaged bytes separately when measured. Report latency and costs alongside quality. A single blended score hides tradeoffs.
