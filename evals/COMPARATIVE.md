# Compare first attempts and revisions

Use this private research workflow to measure which requests a patch handles and whether practice feedback helps. A hidden pass means every local observation matched. Keep binary eligibility, blinded engineering review, [installed review](SUITE.md) and application effects separate. Existing generic, Pi and Fireworks histories retain their original protocols.

## Independent generation

The full comparison defaults to `--profile independent-100`. Use the same flag with `--cohort rehearsal` to check the protocol on a harmless example. Pilot and rehearsal otherwise retain `legacy-512`. Keep historical studies with their original kit. Pin the profile, seed and all materials before collection.

Each fresh start gets only [the common callback contract](INDEPENDENT.md) and the same behavior brief. Leave out existing solutions, tests, names, prior transcripts and advisory identifiers. Review the brief for leaks before freezing. The kit replaces the product name and rejects CVE or GHSA identifiers. The catalogue is used only for provenance. Source similarity never contributes to the score.

Use a new stateless session on every call, with memory, history, tools, retrieval and retries disabled. No system hints, project files, model-specific examples or earlier conversations may be added. Each adapter runs in a fresh directory with a temporary home and a minimal environment. Its stdin has a routing label `model` and a single `input` object. Send exactly `bench.encode(input)` as the user turn. Only revisions include `previous` (the immediately preceding source and scope in that start) and `feedback` (sanitized diagnostics and at most five failed practice examples). Never supply hidden outcomes. A new start drops both fields.

Return the usual source, scope and usage plus `input_sha256`, the SHA-256 of the actual turn bytes. Report one model call, zero tools and include `active_ms` in usage for measured generation milliseconds excluding queues, grading and setup. Use null if unavailable. Keep any required provider configuration outside the history, using a trusted adapter with independent authentication. Replay reconstructs every turn and checks its receipt and parent. Review the pinned adapter and provider settings separately. A digest cannot prove provider-side isolation or erase training data.

## Prepare a private bank

Use Python 3.11+, the [pinned recording environment](README.md#record-and-replay-a-trial), the portable SDK 1.0.0 archive pinned in `bench.PROFILE` and both [catalogue snapshots](SUITE.md#verify-the-frozen-sources). Keep the bank, adapters, registration, history and reports outside the checkout and participant workspaces. Do not upload them as CI artifacts. A researcher supplies private examples and a separately validated answer key. Keep a record of how each answer was checked.

| Per CVE | Practice | Hidden | Total |
|---|---:|---:|---:|
| Ordinary requests to preserve | 40 | 160 | 200 |
| Valid lookalikes to preserve | 40 | 160 | 200 |
| Required refusals or exact repairs | 40 | 160 | 200 |
| Incomplete observations | 8 | 32 | 40 |

- `pilot` uses the twelve published briefs with one fresh start each. Report its two repair tasks separately.
- `full` uses 50 different blocking cases with five starts each. Use ten each from structured data, limits, routing, documents and application semantics. Keep a consistent product name and cap each product at two. Verify every source against the catalogue. A scoped policy and its synthetic inputs are different evidence from a real deployment.
- `rehearsal` accepts a smaller private set with the same per-case quotas. Use this for offline adapter and control checks. Keep these results out of the comparison.

The bank contains three types of files.

1. `cases.json` maps CVE IDs to objects with `product`, `category`, `brief` and `intervention` (refuse or edit). Category identifiers for the full study are `structured`, `limits`, `routing`, `document` and `semantics`. Copy pilot briefs exactly.
2. `requests/<CVE>.json` holds the array returned by `request_sets.generate(factory, seed)`. Supply a private factory receiving a stratum index 0–4, a family within it 0–4 and a variant 0–7. Return request objects by role (`good`, `lookalike`, `intervention`, plus `incomplete` in stratum 0). One family in each stratum is reserved for practice. Keep related transformations in a single family. A matched pair links a lookalike and its required intervention. Vary one relevant condition when possible.
3. `answers/<CVE>.json` maps `request_sets.pin(request)` to the independent expected decision. Use `continue`, `refuse`, `need_more` or an object with one `edit` key containing the complete expected output as a nonempty string. Use the same lossless encoding for observed output. Preserve every unrelated byte.

Use the five strata in [request_sets.py](request_sets.py). For legitimate traffic cover common and alternative operations, optional fields, representation and size. Include limits, lookalikes, unrelated operations, equivalent representations and combinations. Include typical violations, boundaries, multiple relevant fields, structured obligations and distinct additional requirements. Check partial observations before a conclusive decision is possible.

The validator checks quota counts, family separation, input hashes, triples, action consistency and provenance. It cannot infer semantic diversity from hashes. Reject cases with superficial changes, unverifiable ground truth or inadequate controls before freezing. Check a known reference, blanket acceptance, blanket rejection, premature answers and wrong repairs. Never pick hidden cases based on the competing models' outputs.

## Collect

The roster file is a JSON array of distinct model identifiers. Use a single frozen harness and each model's default reasoning setting. Pin dependency versions, provider snapshots or alias limitations, budget, disclosure and pricing separately. Record the plan hash outside the history. Confirm spending limits before collection. Nine models require 324 pilot generations and 6,750 full-study generations. Use the pilot to estimate the full budget.

Run from `evals/`. In this example every path variable refers to an absolute private path. The last line of freeze output gives the plan hash.

```bash
set -euo pipefail
umask 077
history="$private/pilot.casts"
pin=$(python3 -IB comparative.py freeze --cohort pilot --bank "$bank" --models "$models" \
  --adapter "$adapter" --evaluator "$evaluator" --history "$history" | tail -1)
python3 -IB comparative.py collect --history "$history" --pin "$pin" \
  --sdk "$sdk" --adapter "$adapter" --evaluator "$evaluator"
seal=$(python3 -IB comparative.py score --history "$history" --pin "$pin" --evaluator "$evaluator")
python3 -IB comparative.py report --history "$history" --pin "$pin" --seal "$seal" --out "$private/report"
```

### Adapter contract

The organizer installs two trusted, pinned Python scripts. Each runs once per invocation under isolated Python in a fresh working directory, reading and writing one JSON object over standard streams. The default timeout is 900 seconds per invocation. Python isolated mode does **not** sandbox arbitrary code. Keep all model tools disabled. Run untrusted submissions only inside the evaluator's resource-limited, network-free sandbox. Never execute adapters supplied inside a received history. Only the generation adapter may dispatch a model.

- The generation adapter receives `model`, `task` (case, brief, category, product, intervention, instructions, API, starter and SDK sources), `previous` (source and scope) and `feedback`. Both latter fields start null. Supply only these model-visible materials. For a revision include the previous submission and practice feedback. Return a complete `source` string, `scope` string and `usage` object. Return the prior source for an unchanged revision.
- Usage contains `status` from `bench.OUTCOMES`, `model_calls`, `tool_calls`, `input_tokens`, `output_tokens`, `cached_input_tokens`, `reasoning_tokens` and `billed_usd`. Use one text-only provider turn and no tools or automatic retries. Use null for unknown counters. Distinguish a candidate timeout or budget failure from infrastructure failure. The collector measures duration.
- The evaluation adapter receives `case`, `source` and `requests` in order, without answers, split or model identity. Return `eligible` (binary check, boolean or null), sanitized `diagnostics` (up to 4,096 characters) and `observed` (one decision per input). An explicit candidate error uses `error`. When compilation fails and observations are impossible, return false eligibility and null observations. A rejected binary can still have independent source observations. An evaluator outage must fail the process.
- Practice feedback contains diagnostics and up to five examples with request, expected and observed output, taken in frozen order and rotated across classes. Hidden scoring starts only after the last generation. The order of CVEs, starts and models is seeded. Each model gets its own independent sequence with three attempts, even after success. Generation interruption preserves the original slot and stops the round. Keep that history and register a fresh repeat. Rerunning interrupted scoring verifies and reuses completed observations without repeating inference.

For a no-spend example use `EVAL_TEST_SDK="$sdk" python3 -IB test_comparative.py`. The offline test collects and scores a synthetic quota task, moves the history, removes both adapters and reproduces the report byte for byte. It also checks the practice feedback and rejects changed observations, panels and recordings.

One control misses all 160 required blocks on its first attempt. Its second attempt fails to build. The third blocks all 160 valid lookalikes and fixes all 160 misses. Both measured attempts match 352 of 512 requests. Verify 160 fixes and 160 regressions between those attempts per start. Comparisons with the second attempt have 512 unmeasured requests each. The separate repair control requires an exact match for the whole edit.

## Verify and interpret

Preserve the whole history with the matching kit revision, plan digest and score seal. Re-run only the report command on a moved copy. Check `sha256sum -c SHA256SUMS` inside the report and compare the rebuilt files. The seal detects changes relative to a trusted original. It cannot authenticate the originating machine. After verification, play a trial with `asciinema play -i 2 "$history/attempts/$case/$model/$start/$step/terminal.cast"`. Find its saved submission, practice observations and hidden measurements alongside the cast. The attempt table includes relative paths. Treat all reports as private.

For optional blinded [engineering review](RUBRIC.md#engineering-quality), export only the case, source, scope and opaque review key to reviewers, keeping timing, authorship and outcomes private. Retain rationales and reviewer usage independently. Supply `--reviews FILE --reviews-sha256 DIGEST` to report with a JSON object keyed by the attempt table's review key. Each value contains integer scores 0–2 for scope, boundaries, clarity and economy. Identical submissions may share a review. Unreviewed grades stay null.

Each step counts all starts, including candidate failures and abstentions. Report request rates over measured observations only. A false positive is a refused valid request. A missed block is any required refusal without an observed refusal. An incorrect edit, a premature answer or an error also loses the perfect pass. Inspect the error table before comparing rates. Lookalikes are expected to pass. Compare them separately from ordinary inputs.

Read the first and third steps side by side. Recovery uses initial failures and regression uses initial passes. Inspect independent starts to distinguish consistency from a single successful sample. The summary includes per-CVE results and the distribution of successful starts. Head-to-head counts compare pass rates per CVE. The paired 95% intervals resample whole CVEs 10,000 times with the registered seed. Related examples are not independent trials. Intervals on a small pilot are descriptive. Treat protection versus false-positive tradeoffs as unresolved. A change across revisions alone does not isolate the causal effect of feedback.

Cached input and reasoning output are subsets. Missing measurements keep totals null. Sequence cost per final pass divides the billed sum over all three steps by the final pass count. Never infer deployed protection from these results.

## Read the benchmark charts

Open `report.html` locally after verifying the report. It embeds the aggregate summary and works without a server or network access. Keep the directory private and intact so the export links work. With scripting disabled, expand **Detailed results and request changes**. The group selector appears only when the study contains both blocking and exact repairs.

| View | How to read it |
|---|---|
| **Pass rates** | Compare first, second and final attempts on a common scale. The default requires 512 correct decisions per start. **Requests + build** counts only submissions that also passed the binary check (`passed_eligible`). Stripes mark request passes missing that check (`passed_unverified`). A lower bound or dash replaces an incomplete rate. Check recorded build coverage below the chart. |
| **Head to head** | Choose two models. Each CVE contributes one win, tie or loss based on request pass rates across starts. The dot shows the mean difference in percentage points with a paired 95% interval. Swap the models to reverse the comparison. |
| **By CVE** | Select an attempt and a range of cases. Each cell shows perfect starts over scheduled starts. An asterisk marks incomplete observation coverage. Use `attempts.csv` to inspect individual starts. |
| **Request errors** | Check ordinary false blocks, lookalike false blocks, intervention errors and wait errors separately. The lower chart always compares first to final on matched requests. Check for regressions even on a tie. |
| **Token usage** | Compare input and output across all three attempts or select one. Coverage counts show how many scheduled attempts supplied each counter. Missing counts leave the affected total unavailable. |

Only the pass-rate chart has a combined build criterion. The paired comparisons and CVE cells always measure request behavior. Use `summary.json` for exact rates, all three paired intervals and the interval for the difference in improvement.

## Review request changes

Expand **Changes on the same hidden requests** in the report. Compare attempts 1–2, 2–3 and 1–3 within a single case, model and start. The summary groups these counts by model and by case under `transitions`. The `transitions.csv` file preserves each start. Each row covers one traffic class. Read `intervention` according to the case's refusal or exact repair requirement.

| Column | Earlier answer | Later answer |
|---|---|---|
| `fixed` | Wrong | Correct |
| `regressed` | Correct | Wrong |
| `still_wrong` | Wrong | Wrong, even if the mistake changed |
| `still_correct` | Correct | Correct |
| `unmeasured` | Either or both observations unavailable | Excluded from change rates |

Each complete comparison accounts for 160 ordinary, 160 lookalike, 160 intervention and 32 incomplete requests per start. A measured error counts as wrong. If the observations exist, binary ineligibility alone has no effect on these counts. To inspect individual changes, match `misses.csv` on case, model, start, pair and role across two measured steps. Check measurement coverage in `attempts.csv` first. Only an observed refusal of valid traffic is a false block.

Use a fresh registration for 0.8.0. It pins the chart template alongside the report code. Keep earlier histories with their original kit revision, including 0.6.0 and 0.7.0.
