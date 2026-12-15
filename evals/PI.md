# Run one model with Pi

One submission covers 12 cases × 3 repetitions. You can contribute a single model. Organizers compare independently reviewed submissions with matching round digests. The study accepts generated source without a Registry account, signing authority or installed Sphinx environment. Only a separate independent review can award a pass.

## Rehearse for free

From `evals/`, use Python 3.11+, Node.js 22.19+ and npm on a POSIX host. The [round](rounds/sphinx-001.json) uses the project copy of [Pi 1.10.0](https://github.com/earendil-works/pi/releases/tag/v1.10.0). A global Pi installation is unnecessary.

```sh
npm ci --ignore-scripts
python3 -IB bench.py pi --round rounds/sphinx-001.json \
  --model offline/fixture-b --out results/rehearsal
python3 -IB bench.py read-report results/rehearsal/report
```

Expect 36 rows with `kind=dry_run`. The offline provider runs through the real Pi SDK, reads a task and writes a marked starter and note. The alternative `offline/fixture-a` exercises abstention. Neither can be ranked. The runner fetches the public SDK archive and verifies its pinned digest. Supply `--sdk /path/to/eden-epatch-sdk-1.0.0.tar.gz` to any Pi command to use verified local bytes instead. Once npm dependencies are installed this lets you rehearse without network access.

## Collect one model

1. Obtain the exact kit revision and frozen round from the organizer. Check the grading fields before paying for inference. The included round has null grading pins and supports source collection only. An organizer must freeze a **new round** with the independently measured compiler and evaluator SHA-256 values before collecting a rankable study. Use the [evaluation manifest requirements](SUBMISSION.md#behavioral-evidence).
2. Choose an immutable model snapshot recognized by the pinned SDK. Record its provider and exact revision. Treat moving aliases as ineligible. The organizer checks the snapshot against the researcher's methods. A provider may change what an ID resolves to.
3. Configure only the intended provider through your usual private environment. The runner accepts `openai`, `anthropic` and `google`, forwarding only that provider's standard API key variable to the SDK process. Keep all credentials outside plans, files, commands and submissions.
4. Set `ROUND` to the round file and `MODEL` to the exact `provider/snapshot`. The following command can incur provider charges. Use a fresh output directory.

```sh
python3 -IB bench.py pi --round "$ROUND" --model "$MODEL" --out results/my-study
```

Optionally supply `--pricing prices.json` at collection. Use a public schedule ID, effective date and five USD rates per million tokens in this order — ordinary input, cache read, short cache write, one-hour cache write, output. Illustrative example only.

```json
{"source":"example-only","effective_date":"2026-12-01","rates":[2,0.2,2.5,4,8]}
```

The current round requests thinking off and no cache retention. Some providers impose their own caching. The limits per trial are 900 seconds, 40 model calls and 60 tool calls. Freeze provider behavior and any deviations in the [methods note](REPORTING.md#copy-this-methods-note).

## What the runner checks

- The runner verifies the lockfile, Pi package version and registry integrity declaration, installed JavaScript for Pi's coding, agent-core and AI packages, and the adapter before each session. Use a trusted checkout and a clean locked install. These checks do not authenticate an investigator's machine.
- Every run starts with an offline neutral calibration. Every attempt gets a fresh SDK session with in-memory settings, no discovery, no session reuse, no compaction and no automatic retries. Only the provided task files are readable. Writes are limited to the designated source and note. The two authoring skills enter the prompt once. The model has no shell, publishing, network or grading tool.
- The round digest binds the case and prompt bytes, tool profile, dependency pins, SDK, budgets, task order, grading inputs and scoring code. The study digest additionally binds the model, runtime, collection kind and price source. New harness versions or graded inputs require new rounds.
- Time runs from process launch through exit, including Pi startup. UTC timestamps support audit. A monotonic clock measures elapsed milliseconds. Any recovery run belongs in a fresh study. Preserve the original directory even if the process stopped early.

## Read the report

Schema 2 exports `summary.json`, `trials.jsonl` and `SHA256SUMS` under `report/`. `plan.json` contains the full public configuration. Each of the 36 `attempts/<case>/<trial>/` directories contains `attempt.json`, `src/lib.rs` and `scope.md`.

| Fields | Interpretation |
| --- | --- |
| `harness_version`, `runtime`, `model`, `order` | Measured Pi and Node versions, platform, selected model and position in the frozen schedule. Record the Pi version in the methods note too. |
| `usage`, `stop_reason` | Model dispatches, executed tools, observed retries, completed assistant calls, wall time and stop condition. Only final assistant messages supply token totals. |
| `input_tokens`, `cached_input_tokens`, `cache_write_tokens` | Total input includes reads and writes. One-hour writes are a subset of writes. Reasoning is a subset of output. Never sum subsets twice. |
| `usage.observed`, `usd`, `cost_basis` | Partial counters survive interruption. Unknown totals remain null. Provider-reported bills take precedence over optional estimates. Missing prices or incomplete usage leave cost unknown. |
| `stage`, `passed`, `review`, `matches` | Generation outcomes and later verified evidence. Scores use the [blind review rubric](RUBRIC.md). Two reviews report exact agreement across the four dimensions. |

Summary metrics include denominators, p10, median and p90. Verified results include the observed group counts and a 95% percentile interval from 2,000 fixed-seed bootstrap samples of 12 whole CVEs. This describes variability across these public cases. It cannot establish generalization to unseen cases. Keep application-level protection separate using [real software controls](IMAGES.md).

## Submit and reproduce

Keep the frozen directory unchanged. Put the methods note beside it. Include **Pi version**, model revision, plan and round digests, collection dates, hardware class, pricing assumptions and deviations. Review source, notes and identifiers for privacy and redistribution rights. Share the cleared study directly or in a research PR under `evals/submissions/<study-id>/`. Exclude secrets, inferred reasoning, raw messages, event streams, logs, binaries, host paths and account data.

A second researcher uses a trusted copy of the kit. No supplied adapter, patch or executable is loaded during reproduction.

```sh
python3 -IB bench.py pi-report --round "$ROUND" results/my-study --out results/independent
diff -r results/my-study/report results/independent
```

Reproduction requires all trials and checks input identities, original bytes, counters and regenerated report hashes. It preserves the submitted state in the original bytes. Record the independent reproduction and evidence review separately. Historical schema 1 reports can be inspected with `read-report` and stay in their original comparisons.

## Independent review and comparison

The organizer verifies the methods, frozen model snapshot, evidence and independence of each study. Observe the [Tier 2 requirements](SUITE.md#independent-tier-2-review). Use an organizer-controlled JSON review index with these exact fields.

- `round_sha256` identifies the common round. `studies` maps each `plan_sha256` to an object containing its original `trials_sha256` and `attempts`.
- `attempts` maps every exact `attempt_sha256` to an object with four fields. Use `evidence` for the [build and observation object](SUBMISSION.md#behavioral-evidence), `installed` for the independently verified [installed review object](SUITE.md#independent-tier-2-review), `scores` for zero to two blinded four-dimension score objects and `build_failure_sha256` for an independently confirmed compilation failure. Use null for absent objects and digests. A failed generation uses three nulls and an empty scores list.
- An exact behavioral match needs installed evidence to qualify. Verified candidate failures count against the model. Infrastructure interruptions or pending evidence keep the comparison open. A trusted verifier must authenticate receipts outside the kit. Never accept the submitter's own review or digest as independent authority.

After independent review, set `INDEX` to the organizer's file and `DIGEST` to its independently obtained checksum. The command rechecks reproduction and review for each study before emitting the ranking.

```sh
python3 -IB bench.py pi-compare --round "$ROUND" \
  --reviewed "$INDEX" --reviewed-sha256 "$DIGEST" \
  results/study-a results/study-b --out results/comparison
```

The output contains `comparison.json` and one reviewed report per plan. Equal pass counts are ties. Compare latency, coverage, price and engineering quality separately. These are independent collections over matched cases. Keep paired multi-model experiments and other harnesses in their own comparison groups.
