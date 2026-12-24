# Reporting standard for Sphinx patch studies

**Pi report schema 2** · [Researcher skill](skills/eden-eval-reporting/SKILL.md) · [0.13 round template](rounds/sphinx-013.json) · [Scoring](RUBRIC.md)

For [private Fireworks studies](FIREWORKS.md), keep the entire report internal. Retain independent UTC registration and snapshot evidence, neutral probe receipts and call journals separately from the study. Match the schedule, runtime, task hashes and exact round before comparing. A dispatch without a settled receipt has unknown cost. Include cache hits in input and reasoning in output exactly once. Preserve missing counters as null and identify estimates separately from invoices.

For [Sphinx 0.13](SPHINX-013.md), the **round** uses schema 3. Record the SDK archive digest and the frozen Sphinx archive digest with the methods. Keep the CLI starter result, component versions, installed Tier 2 result and application effect separate. A version check or unsigned callback cannot establish protection.

`read-report` also regenerates the 0.13 totals and HTML from the 36 rows. Use the matching version of the kit. A consistent report still needs full study reproduction with `pi-report` and independent evidence review before ranking.

For official Pi submissions follow [the schema 2 data contract](PI.md#read-the-report). Record the observed Pi package name and exact version in your methods note. The runner checks them on every attempt. Use `python3 -IB bench.py read-report REPORT_DIR` to inspect either schema and check the files. Historical schema 1 results stay in their original comparisons.

The generic protocol below uses [schema 1](examples/study.json) and [its own attempt format](SUBMISSION.md). For other harnesses include the exact version in the public harness label and methods note.

A result should let a second researcher answer three questions. Which trials were scheduled? What was actually measured? Which effects did an independent reviewer confirm?

The unit of collection is **one case, one system, one repetition, under one frozen plan**. Keep the original attempts. The public report is a derived view. Rebuilding it requires the same trusted scorer revision and inputs.

## 1. Before the first call

Copy [study.json](examples/study.json) and give the round a unique public identifier. Replace the example model snapshots, settings, rates, price references and grading pins. Freeze a public methods note and the plan alongside the template inventory from [suite preparation](README.md#prepare-the-complete-study). Publish or timestamp their checksums before collection. Changes to the plan, scorer or evaluator start a separate comparison.

The plan's `reporting` section is required for report export. Schema 1 accepts exactly one collection entry per system ID. Keep the researcher skill and plan outside every candidate workspace.

| Declaration | Meaning |
| --- | --- |
| `kind` | Use `dry_run` for calibration and examples. Use `research` for actual generation. Never mix them in a ranking. |
| `timing` | `adapter` uses the elapsed time measured by `run`. For `manual`, use a monotonic timer and the [manual protocol](SUBMISSION.md). |
| `adapter_sha256` | SHA-256 of the exact adapter file or a frozen manifest of its runtime components. Use null for manual collection. The collector must independently verify these bytes. |
| `token_source` | `provider` for service usage counters, `harness` for locally measured usage with the documented tokenizer, or `unavailable` for null token counts. |
| `cache` | `disabled`, `isolated` per trial, `shared` across trials, `provider` controlled or `unknown`. Declare shared state and potential order effects. |

Model comparisons require one harness, adapter, timing method and cache policy. Use the system track to compare whole agent setups. Never pool tracks. Declare limits on comparisons where tokenizers, caching, pricing or hardware differ.

### Copy this methods note

- **Study** — round, research question, track, exact kit commit, study UUID, plan digest, primary or replication status, registration and collection times in UTC.
- **Models** — provider and immutable snapshot per system, inference settings, context limit, seed policy, tokenizer and any provider instructions.
- **Environment** — adapter and dependency revisions, host class, tool access, resource limits, cache scope and cancellation behavior.
- **Design** — public or withheld cohort, context and token limits, study spending limit, repetitions, paired order randomization and seed, retry policy, prior exposure to public solutions and any deviations.
- **Measurements** — timer boundaries, counter sources, billing units, USD schedule and effective date, unavailable metrics and handling of retries.
- **Verification** — builder and evaluator pins, installed image, independent control outcomes, review index digest, reviewer blinding and any untested application effects.

Use generic host classes and public identifiers. Exclude machine names, accounts, credentials, transcripts, personal data and private links.

## 2. During collection

Randomize system order within each case and repetition. Keep one fresh workspace per trial. Preserve a private audit trail of order, monotonic duration, initial output and provider totals including all retries. If an attempt fails, keep its original slot and status. Document infrastructure failures. Put any rerun in a separately identified round.

Follow the [field definitions](SUBMISSION.md). Record missing values as JSON null. Zero means measured zero. Cache hits are part of input tokens and reported reasoning tokens are part of output. Count each once. Keep provider bills separate from estimates and record a null price schedule when conversion is unreliable.

Keep the blinded engineering review separate from the model and the independent installed check. Use the [four anchored scores](RUBRIC.md#engineering-quality) and retain a rationale for each. An unsigned build or a self-reported match cannot earn installed credit.

For Fireworks, check `metrics.quality.rated` against `metrics.quality.submitted`. A ranked comparison requires [blinded scores and the review digest](PI.md#independent-review-and-comparison) for every submission. Report the distribution across all submitted sources alongside quality on passes. Count `install_failed` only for independently confirmed candidate failures. Keep unobserved behavior groups visible even when the installation outcome is final.

## 3. Export and reproduce

From `evals/`, use the same frozen plan, SDK and [full results tree](SUITE.md#run-a-study). Choose a fresh directory outside the results tree.

```sh
python3 -IB bench.py suite --sdk "$sdk" --plan "$plan" \
  --results "$study/results" --recordings "$study/private.casts" --report-dir "$study/report"
(cd "$study/report" && sha256sum -c SHA256SUMS)
```

For a reviewed report, append `--reviewed "$review_index" --reviewed-sha256 "$review_digest"` to the Python command. Use the independently obtained digest and a new report directory. Preserve the pending report. The verifier authenticates installed evidence separately.

| File | What to inspect |
| --- | --- |
| `summary.json` | Frozen plan, inputs, scorer and review pins, per-case outcomes, paired counts, system summaries and measurement coverage. |
| `trials.jsonl` | One JSON object per scheduled trial, including failures. Join by `plan_sha256`, `case`, `system` and `trial`. The repetition restarts at 1 per case and system. `attempt_sha256` identifies the exact collected attempt. |
| `SHA256SUMS` | Digests of both files. Obtain the expected checksums independently. Anyone able to edit the archive can also edit a bundled checksum. |

Each row retains status, call and token counts, wall milliseconds, cost basis, source and ELF measurements, blinded scores, group matches, review references and the final outcome when available. Source metrics are null outside submitted trials so that empty starter files cannot make a model look efficient. Scope text, code, logs and raw observations stay out of this export. The report includes plan labels. Review them before sharing.

A reviewer can use a trusted copy of the same revision, independently approved evidence and the original attempt files to regenerate a second report. Compare both directories with `diff -r`. Never execute submitted adapters, sources or binaries during report reproduction. Identical output establishes reproducible arithmetic. The collector still owns measurement accuracy and the reviewer owns evidence authenticity.

## 4. Publish denominators alongside results

Show attempts, passes, failures and pending counts for every system. Split decision results by required action. Use paired case and repetition outcomes. Treat CVEs as the independent units for uncertainty estimates. Never count the individual checks as independent CVEs.

- **Effectiveness** — a pass requires `reviewed_t2`. Infrastructure interruptions and missing evidence remain pending. Wait for complete comparisons before ranking. Report real application outcomes separately using [software controls](IMAGES.md).
- **Time and usage** — show medians or totals with the measured count over all scheduled attempts. For example, 31 measured token counts out of 36 means five missing observations. Leave the total unknown.
- **Cost** — show counts of billed, estimated and unknown trials. Label mixed totals explicitly. A missing cost prevents a complete total. Cost per pass includes failures and is undefined while outcomes are pending or no attempt passes.
- **Size and sophistication** — compare source bytes, inspected ELF bytes and blinded review scores on their stated populations. Report the number of scored passes. Avoid inferring quality from code length.

The sample plan covers 12 cases × 2 systems × 3 repetitions. Expect 72 rows and 36 pairs. A complete dry run tests recording only. For a research contribution, include the report, methods note and the [reviewable submission](SUBMISSION.md#contribution-checklist).
