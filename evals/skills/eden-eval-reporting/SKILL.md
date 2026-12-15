---
name: eden-eval-reporting
description: Plan, collect, audit and export Sphinx patch benchmark results across agent harnesses. Use for researcher-side study design, missing metrics, trial provenance, budget accounting and independent reproduction. Exclude from patch generation and candidate grading.
---

# Report a Sphinx study

Work from a trusted checkout of `evals/`. Follow [reporting schema 1](../../REPORTING.md). If using a separately installed skill, locate the matching kit revision first. Keep this skill, the plan and all results out of the agent workspace.

## Freeze the methods

1. Identify the round, comparison track and goal. Use [study.json](../../examples/study.json) for the twelve-case roster. Distinguish dry runs from research. Separate model comparisons from whole-system comparisons.
2. Pin the model snapshots, budget, adapter bytes, timing method, cache scope, tokenizer, pricing source and evaluator. Verify the adapter digest locally. Record a public methods note and preserve the exact plan and input digests before generation.
3. Pair by case and repetition. Randomize system order within pairs. Record the order privately. Give each model only its generated task and the two authoring skills.

## Collect the entire roster

Follow [the submission contract](../../SUBMISSION.md). Preserve the first result of every trial including timeouts, abstentions and infrastructure failures. Capture elapsed milliseconds and all calls, retries and costs using independent counters. Keep unknown values null. Do not add subset token counts to totals. Never infer missing measurements from generated text.

Keep the original usage record. Attach separately blinded scores only after review. Give installed credit only through an independently pinned review index. Never self-certify a patch or run code from an untrusted study.

## Recompute before sharing

With the frozen paths supplied by the researcher, run the [export command](../../REPORTING.md#3-export-and-reproduce). Use a fresh output directory. Stop on missing or extra attempts, changed pins or checksum differences. Regenerate from trusted inputs to resolve discrepancies.

Report the study kind, plan digest, measured counts over scheduled counts, paired outcomes and pending cases. Separate estimates from bills, source size from ELF size, and engineering scores from installed effects. Identify incomplete data and keep dry runs out of rankings. Review all public labels and notes for sensitive information. Share only the approved submission.
