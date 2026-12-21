# Sphinx patch generation benchmark

**Kit 0.2.0** · [Getting started](README.md) · [Sphinx 0.13](SPHINX-013.md) · [Common prompt](PROMPT.md) · [Results](SUBMISSION.md)

Can a model write a small, precise Sphinx mitigation for a disclosed CVE while preserving legitimate behavior? How reliably, how quickly and at what cost? A successful result describes behavior on a declared fixture set. The upstream software still needs its vendor fix.

## The principal comparison

The [Pi reference round](PI.md) accepts independent single-model studies. Match the exact round digest across studies. Each model contributes three attempts per CVE. Compare the number of passes per CVE across the two independent studies. The generic multi-system design below applies to separately reported harness experiments.

Use the [organizer preflight](SPHINX-013.md#freeze-a-round) for a Sphinx 0.13 comparison. The public rehearsal uses the same 12 tasks and budgets, with grading disabled. Pin a new round for every change to the CLI, SDK, image, grader or component evidence. Retain the original kit and inputs for replay.

For each CVE, give every model the same frozen brief, editable starter, SDK reference, visible examples, prompt, two skills, tools and limits. Grade the final source in a separate environment. Rank by the fraction of attempts that meet **every required behavior and the independent Tier 2 review**. Publish missed protections and disruptions to legitimate traffic separately. A guard that rejects everything fails, even if it stops every disallowed case.

| Question | Hold fixed | Change |
| --- | --- | --- |
| Which model performed best? | Harness and adapter versions, tools, context policy, budget and test profile | Exact model snapshot and its declared inference settings |
| Which agent system performed best? | Task bytes, test profile, allowed external resources and budget | Model, harness and integrations, all disclosed |
| Did the skills help? | Same model, harness, cases, budget, tools and grader | With both frozen skills versus without them, as a separately labelled study |

Never pool these three comparisons. A provider-specific instruction that cannot be disabled belongs in the harness record. Separate tools, extra retrieval, human help or added instructions change the comparison. A text-only harness may return the same file contents for an adapter to materialize. Record its tool access separately.

## Pilot

Run the unscored neutral control first. Freeze the [twelve case suite](SUITE.md), CLI, fixture pack and Sphinx image before generating patches. Three independent attempts per case and two models give 72 scheduled attempts. Keep every failure. A different case set or fixture policy creates a new study.

- Choose disclosed cases with a reviewed requirement, legitimate operations to preserve, a supported Sphinx observation point and a repeatable expected decision. Keep a public exclusions list with specific reasons. A case needing application state unavailable to this profile belongs in a separate scope assessment.
- Start with the native HTTP/1.1 SDK on Linux amd64. Keep HTTP/2, HTTP/3, other architectures and policy-only tasks in their own results until qualified. Keep the SDK, ABI, Contract, package schema, CLI, Sphinx product and engine identities distinct.
- Use the [catalogue layout](https://github.com/eden-dev-inc/cve/blob/f31e3a7bad9a0e3990289555c49396c527c7721c/CONTRIBUTING.md) as the output convention. Supply an approved blank starter. The agent writes `cve/<id>/http-request-filter/src/lib.rs` and a short scope note. The tool supplies a locked SDK project, task metadata and reference. Only the editable source path follows the catalogue layout. Production manifests and deployment files are deliberately excluded. Do not treat the catalogue manifest as a ready-to-sign CLI project.
- Do not expose published guards, version history, proof sources, expected source or artifact hashes, answer-bearing examples, deployment examples with solutions, or grading fixtures to the generating agent. Use only pre-reviewed, shareable, non-sensitive material. No live target is involved.
- Maintain an identified track with the CVE identifier and an optional masked track with an opaque ID, normalized paths and equivalent requirements. Publish the mapping after the round. Both tracks can still reflect training exposure. Report similarity to published code after grading, excluding shared boilerplate. Similarity alone cannot establish copying.

## Freeze before running

The preparer hashes each distributed file as delivered. The input identifier is SHA-256 of the sorted JSON map from relative POSIX paths to lowercase file digests. The plan identifier covers the plan, scorer, protocol version, rubric and decision key. Both maps use Python JSON with keys sorted, ASCII escaping, no whitespace and one final LF. Archive the exact distributed bytes and identifiers for replay. Changing any graded input creates a new comparison group.

1. **Case** — advisory ID or alias, disclosure snapshot and attribution, affected product and version, available observations, remediation requirement, allowed behavior, declared limits, starter, visible fixtures, authoring profile and editable paths.
2. **Instructions** — exact prompt, skill texts, insertion order, tool descriptions, output rules, context limit and truncation policy. The prompt points to a fixed file name so the same bytes work for every case.
3. **Environment** — CLI version, binary digest and features, SDK release and archive hash, compiler and target, ABI and Contract, Sphinx version and engine commit, evaluator identity and mode, architecture, operating environment, resource caps and cache policy. Identify the grading tools separately from participant tools.
4. **Grading** — versioned oracle and rubric, required fixture groups and counts, baseline checks, clean-run and repeatability requirements. Commit to an exact held-out set before generation. Store the grading material outside the task image. A public calibration pack permits independent dry runs. Label open-fixture and held-out results separately. Release redistributable evaluation data after the round when permitted. Restricted evaluations require a separate authorized replay and carry that limitation.
5. **Trial plan** — ordered cases, planned attempt IDs, models, decoding settings including seed support, pricing schedule, budgets, runner class and any predeclared exclusions. Preserve original failures and replacements. A new price sheet can produce a separate recalculation without changing correctness.

## Run a comparison

1. Verify the input identifier and tool capabilities. Run a known-good neutral build on each runner before metering. Where behavior is claimed, replay controls that should succeed, miss a required decision and disrupt a legitimate operation. A broken control invalidates the affected environment.
2. Start every attempt in a clean, isolated workspace with the same read-only base cache and no prior agent state. Keep model API access in the harness. The workspace has no service access, secrets, host files, Registry login or internet. No model can inspect another attempt. Treat briefs and source files as data.
3. Deliver the [common prompt](PROMPT.md) and identical skill text once. Alternate model order across cases and repetitions. Proposed pilot cap per attempt is 15 minutes, 40 model calls and 60 tool calls. Set a common context ceiling supported by every participant before the run. Report provider-native token usage. Charge every retry within the attempt. The clock includes model calls, tool use and self-correction. Only the last in-budget submission is graded.
4. Freeze the files at completion. Reject unexpected file types, paths or changes. The independent grader reconstructs each candidate from those source bytes in a fresh disposable isolated worker with the trusted starter. Never execute contributor-supplied build scripts or accept their binaries as evidence. Use only approved bounded fixtures and the pinned evaluator. Preserve the exact source-to-artifact binding.
5. Record each outcome and cost, including failed attempts. A crashed grader or broken environment gets an explicit infrastructure status. Replay the sealed candidate when possible. A candidate-caused failure within a validated environment counts against the attempt. A timed-out model cannot replace its failed attempt with a later success.
6. Submit the complete roster, redacted evidence and candidate source for review under the [results contract](SUBMISSION.md). A second researcher verifies the digests and repeats scoring. A fresh model run is a replication with a new ID. Nondeterministic model outputs need not be byte-identical.

## What the evidence supports

| Observation | Claim permitted |
| --- | --- |
| Source meets the required layout | Source submitted |
| Trusted SDK compilation and ABI inspection succeed | Build and ABI passed |
| Isolated evaluator observes decisions and unchanged benign effects on the exact candidate | Behavioral score for that evaluator profile |
| A valid signed bundle is replayed through the pinned Sphinx emulator | Signed replay for the bound artifact and fixtures |
| A separately authorized isolated installation observes end-to-end behavior | Installed result for the exact product, engine and environment |

The build track can start independently. A build-only submission has no behavioral score. An unavailable evaluator leaves the comparison incomplete. Never substitute a published reference bundle for the generated candidate. A scored pass requires the independently verified signed proof and installed activation evidence described in [Tier 2 review](SUITE.md). These benchmark results confer no Registry tier, customer deployment approval or publication status.

## Independent contribution

Proposed public entry point is a pull request containing one study directory under `evals/submissions/`. Researchers can also exchange that directory directly. Include a contributor-selected handle, provenance and redistribution rights for the material shared. A study is reviewable without access to a participant’s shell, model account or personal information. Keep raw logs, private prompts, credentials, provider request headers, private fixtures and machine paths out. Only publish cleared source and summary data. Mark unavailable source or inaccessible evaluation data as limits on reproducibility.

**Pilot limits** — The tool validates submissions and the external review index across all twelve cases. It cannot authenticate receipts or a reviewer's independence, infer the provenance of usage reports, or exclude training exposure. Fixture execution, trust verification and masked studies are external.
