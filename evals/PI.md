# Run one model with Pi

One submission covers 12 cases × 3 repetitions. You can contribute a single model. Organizers compare independently reviewed submissions with matching round digests. The study accepts generated source without a Registry account, signing authority or installed Sphinx environment. Only a separate independent review can award a pass.

## Rehearse for free

From `evals/`, use Python 3.11+, Node.js 22.19+ and npm on a POSIX host. The [0.13 rehearsal](rounds/sphinx-013.json) uses the project copy of [Pi 1.10.0](https://github.com/earendil-works/pi/releases/tag/v1.10.0). A global Pi installation is unnecessary. [Install and activate the recorder](README.md#record-and-replay-a-trial) before collecting.

```sh
npm ci --ignore-scripts
python3 -IB bench.py pi --model offline/fixture-b --out results/rehearsal
python3 -IB bench.py read-report results/rehearsal/report
asciinema play -i 2 results/rehearsal.casts/CVE-2021-43798-1.cast
```

Expect 36 rows with `kind=dry_run`. The offline provider runs through the real Pi SDK, reads a task and writes a marked starter and note. The alternative `offline/fixture-a` exercises abstention. Neither can be ranked. The runner fetches the public SDK archive and verifies its pinned digest. Supply `--sdk /path/to/eden-epatch-sdk-1.0.0.tar.gz` to any Pi command to use verified local bytes instead. Once npm dependencies are installed this lets you rehearse without network access.

## Collect one model

For Fireworks use the [private study workflow](FIREWORKS.md), including when you submit a single model. It handles full resource names, checks the route against a reviewed snapshot and registers one plan per model. Keep these reports internal.

1. Obtain the exact kit revision and frozen round from the organizer. The public 0.13 rehearsal refuses paid providers. Before paying for inference, confirm the round digest and the CLI, evaluator and Sphinx image archive hashes with the organizer. See [freeze a round](SPHINX-013.md#freeze-a-round).
2. Choose an immutable model snapshot recognized by the pinned SDK. Record its provider and exact revision. Treat moving aliases as ineligible. The organizer checks the snapshot against the researcher's methods. A provider may change what an ID resolves to.
3. Configure only the intended provider through your usual private environment. The runner accepts `openai`, `anthropic` and `google`, forwarding only that provider's standard API key variable to the SDK process. Keep all credentials outside plans, files, commands and submissions.
4. Set `ROUND` to the frozen round file and `MODEL` to the exact `provider/snapshot`. Prepare the price and exposure declarations below. Use a fresh results directory.

### Estimate and register

Use the current provider schedule to create `prices.json`. Record a public schedule ID, effective date and five USD rates per million tokens in order — ordinary input, cache read, short cache write, one-hour cache write, output. These numbers illustrate the format only.

```json
{"source":"example-only","effective_date":"2026-12-01","rates":[2,0.2,2.5,4,8]}
```

Choose a study spending limit in USD. Declare prior exposure to the public solutions with `--exposure unknown`, `possible`, `known` or `none_declared`. Use `unknown` when you lack information about training. Explain the choice and any use of catalogue material in the [methods note](REPORTING.md#copy-this-methods-note).

```sh
python3 -IB bench.py pi-plan --round "$ROUND" --model "$MODEL" \
  --pricing prices.json --max-usd 50 --exposure unknown --out results/registration.json
```

This step makes no model calls. It saves the exact plan with a fresh UUID and prints the plan SHA-256 and conservative spending estimate. With the illustrative rates, the reserve is $1.179648 per attempt and $42.467328 for all 36. Each reserve uses the highest of the four input rates and the output rate at the attempt caps, rounded up to a whole microdollar.

Before a ranked run, give the organizer the **study ID and plan digest** for an independent UTC timestamp. The organizer keeps an append-only register including interrupted studies, selects the primary registration for each model before results arrive and lists later replications separately. A local marker prevents an accidental second launch of the same file. Only an external record can distinguish a first run from copies made elsewhere.

### Launch once

The following command can incur charges. It consumes the registered price schedule, declared exposure and limit, and records all 36 slots.

```sh
python3 -IB bench.py pi --round "$ROUND" --registration results/registration.json \
  --out results/my-study
```

The runner saves a sibling `.started` file before the first trial. Keep it private. For unranked exploration, a single `pi` command also accepts the `--model`, `--pricing`, `--max-usd` and `--exposure` flags used above in place of `--registration`.

Before each attempt the runner reserves the full attempt estimate from the remaining limit. Actual charges use reported bills when available, otherwise the supplied rates. An insufficient reserve, an unknown charge, a charge above the reserve or an infrastructure failure stops further paid calls. Unstarted rows stay pending with `spend_limit` and zero dispatches. Keep the original study after an interruption. Register any replication separately. Use a provider-side limit as well. Unexpected fees, rate changes and provider accounting can exceed the local estimate.

### Common limits

The 0.13 round retains the limits of `sphinx-002`. Each attempt has 900 seconds, 40 model calls, 60 tool calls, a 65,536-token context per request, 262,144 cumulative input tokens including cache activity, and 16,384 cumulative output tokens. The default profile requests thinking off and no cache retention. Some providers impose caching. The separate Fireworks round requests low reasoning and per-attempt cache isolation.

The adapter checks model capacity and bounds the serialized request in UTF-8 bytes before sending, reserving space for output. This conservative check can stop a call before the model's actual tokenizer would. It limits each response to the remaining allowance and checks the provider payload for an explicit output limit. Native counters after each response and during reproduction enforce the token limits. A missing meter blocks further generation. Record any differences in provider settings or accounting.

`read_task` returns at most 8,192 bytes of JSON-encoded text per call, including any continuation notice. The same limit applies to the directory listing at `path=""`. Start with `offset=0` or omit it. For a truncated result, pass the returned `next_offset` as the next `offset` on the same path. Offsets and the optional `limit` of 1 to 8,192 count UTF-8 bytes. A page can be shorter to accommodate escaped characters or avoid splitting a character. Each page consumes a tool call and remains in context. Read only the sections you need.

## What the runner checks

- The runner verifies the lockfile, Pi package version and registry integrity declaration, installed JavaScript for Pi's coding, agent-core and AI packages, and the adapter before each session. Use a trusted checkout and a clean locked install. These checks do not authenticate an investigator's machine.
- Every run starts with an offline neutral calibration. Every attempt gets a fresh SDK session with in-memory settings, no discovery, no session reuse, no compaction and no automatic retries. Only the provided task files are readable. Writes are limited to the designated source and note. The two authoring skills enter the prompt once. The model has no shell, publishing, network or grading tool.
- The round digest binds the case and prompt bytes, tool profile, dependency pins, SDK, budgets, task order, grading inputs and scoring code. The study digest additionally binds the model, runtime, collection kind and price source. New harness versions or graded inputs require new rounds.
- Time runs from process launch through exit, including Pi startup. UTC timestamps support audit. A monotonic clock measures elapsed milliseconds. Any recovery run belongs in a fresh study. Preserve the original directory even if the process stopped early.

## Find a recording

For a study at `results/my-study`, keep `results/my-study.casts/<case>-<trial>.cast` private. Each started trial has a separate output-only asciicast v2 file. Its `attempt.json` holds `cast_sha256`. A slot stopped before dispatch by the spending limit has a null digest and no recording. Keep any interrupted cast for investigation.

Use `pi-report` to verify a received study with its sibling recordings. To restore from the [private history](README.md#keep-and-restore-a-private-history) alone, pass `--history results/my-study.casts` in place of the study path. Both reproduction and comparison reject missing, incomplete, mismatched or altered recordings. Give a reviewer the history separately through a private channel. The public `read-report` command only checks the exported report. Reproduce older rounds with the original kit revision.

## Read the report

Open `report/report.html` locally. Schema 2 exports this script-free view, `summary.json`, `trials.jsonl` and `SHA256SUMS` under `report/`. `plan.json` contains the full public configuration. Each of the 36 `attempts/<case>/<trial>/` directories contains `attempt.json`, `src/lib.rs` and `scope.md`.

For Sphinx 0.13, **Behavioral coverage** shows scheduled, measured, matched and mismatched groups separately. The 99 groups across three repetitions give 297 scheduled checks. A rehearsal measures zero of them. A dash in the matched columns means the evaluator has no observations yet. The denominator for the pass rate remains 36 attempts.

| Fields | Interpretation |
| --- | --- |
| `harness_version`, `runtime`, `model`, `order` | Measured Pi and Node versions, platform, selected model and position in the frozen schedule. Record the Pi version in the methods note too. |
| `usage`, `stop_reason` | Model dispatches, executed tools, observed retries, completed assistant calls, wall time and stop condition. Only final assistant messages supply token totals. |
| `input_tokens`, `cached_input_tokens`, `cache_write_tokens` | Total input includes reads and writes. One-hour writes are a subset of writes. Reasoning is a subset of output. Never sum subsets twice. |
| `usage.observed`, `usd`, `cost_basis` | Partial counters survive interruption. Unknown totals remain null. Provider-reported bills take precedence over optional estimates. Missing prices or incomplete usage leave cost unknown. |
| `stage`, `passed`, `review`, `matches` | Generation outcomes and later verified evidence. Scores use the [blind review rubric](RUBRIC.md). Two reviews report exact agreement across the four dimensions. |

The report separates infrastructure and spending stops from model failures. A failed behavioral observation can have several reasons, such as missed refusal and disruption of allowed traffic. Reason counts can exceed the number of failed attempts. Unstarted slots stay outside time and price distributions.

Summary metrics include denominators, p10, median and p90. Verified results include the observed group counts and a 95% percentile interval from 2,000 fixed-seed bootstrap samples of 12 whole CVEs. This describes variability across these public cases. It cannot establish generalization to unseen cases. Keep application-level protection separate using [real software controls](IMAGES.md).

## Submit and reproduce

**Fireworks results stay internal.** Use the private handoff in [FIREWORKS.md](FIREWORKS.md) for that profile. The public submission instructions apply only to cleared public studies.

Keep the frozen directory unchanged. Put the methods note beside it. Include **Pi version**, model revision, plan and round digests, collection dates, hardware class, pricing assumptions and deviations. Review source, notes and identifiers for privacy and redistribution rights. Share the cleared study directly or in a research PR under `evals/submissions/<study-id>/`. Exclude secrets, inferred reasoning, raw messages, event streams, logs, binaries, host paths and account data.

A second researcher uses a trusted copy of the kit. No supplied adapter, patch or executable is loaded during reproduction.

```sh
python3 -IB bench.py pi-report --round "$ROUND" results/my-study --out results/independent
diff -r results/my-study/report results/independent
```

Reproduction requires all trials and checks input identities, original bytes, counters and regenerated report hashes. It preserves the submitted state in the original bytes. Record the independent reproduction and evidence review separately. Historical schema 1 reports can be inspected with `read-report` and stay in their original comparisons.

## Independent review and comparison

The organizer verifies the methods, frozen model snapshot, evidence and independence of each study. Observe the [Tier 2 requirements](SUITE.md#independent-tier-2-review). Use an organizer-controlled JSON review index with these exact fields.

- `round_sha256` identifies the common round. `studies` maps each `plan_sha256` to an object containing its original `trials_sha256`, `attempts` and `registered_at`. The last field is the independent registration timestamp in ISO 8601 UTC and must precede every trial. Confirm the ID, primary registration and exact plan digest against the organizer register before including a study.
- `attempts` maps each `attempt_sha256` to four common fields. Use `evidence` for the [build and observation object](SUBMISSION.md#behavioral-evidence), `installed` for the independently verified [installed review object](SUITE.md#independent-tier-2-review), `scores` for up to two blinded [rubric scores](RUBRIC.md#engineering-quality) and `build_failure_sha256` for an independently confirmed compilation failure. Use null for absent objects and digests. A failed generation uses three nulls and an empty scores list.
- An exact behavioral match needs installed evidence to qualify. Verified candidate failures count against the model. Infrastructure interruptions or pending evidence keep the comparison open. A trusted verifier must authenticate receipts outside the kit. Never accept the submitter's own review or digest as independent authority.

**Confirmed installation failure on 0.13.** When the reviewer has independently established that the candidate caused the failure, keep `installed` and `build_failure_sha256` null. Retain the ABI-passing build in `evidence`. Add an `install_failure` object with the following fields. Omit this object for any other result.

| Field | Required value |
| --- | --- |
| `cause` | `candidate` |
| `reason` | `admission_refused`, `activation_refused` or `parity_mismatch` |
| `attempt_sha256` | Exact reviewed attempt |
| `artifact_sha256` | Artifact from that attempt's build |
| `image_archive_sha256`, `evaluator_sha256` | Both identities from the frozen grading inputs |
| `receipt_sha256` | Digest of the original independently verified failure record bound to this attempt |

If admission or activation failed before behavior could be measured, keep `observations` null. A parity failure requires the matching emulator observations. The result is `install_failed` and counts once in the denominator. A failed positive receipt, an infrastructure outage, a missing control or an unexplained rejection cannot establish candidate fault. Keep the study pending until reviewed.

**Blinded quality for Fireworks.** For every submitted source, including failed builds, supply one or two score objects and `blind_review_sha256`. The digest identifies the independent review note with the rationale for all four scores, retained privately. Remove model, operator, time, cost and outcome information from review materials. Keep a separate mapping to the original attempt. Leave the digest absent for attempts without a submission. A missing review keeps the comparison unranked. Quality never changes installed credit.

After independent review, set `INDEX` to the organizer's file and `DIGEST` to its independently obtained checksum. For 0.13, supply the same [operator inputs](SPHINX-013.md#freeze-a-round) to recheck the image and controls before reproducing and comparing the studies. The old schema 2 round only needs its own SDK and review arguments.

For Fireworks, add `--review-inputs "$PRIVATE"` and use the private study directories and a private output path.

```sh
python3 -IB bench.py pi-compare --round "$ROUND" \
  --sdk "$SDK" --eden "$EDEN" --image "$IMAGE" --controls "$CONTROLS" \
  --calibration "$CALIBRATION" --evaluator "$EVALUATOR" \
  --reviewed "$INDEX" --reviewed-sha256 "$DIGEST" \
  results/study-a results/study-b --out results/comparison
```

The output contains `comparison.html`, `comparison.json` and one reviewed report per plan. For every pair a CVE awards one win to the model with more successful attempts out of three, or a tie. The delta is the left pass rate minus the right rate. Its 95% interval comes from 2,000 fixed-seed resamples of the 12 paired CVEs. Equal pass counts are ties. Compare latency, coverage, price and engineering quality separately. These are independent collections over matched cases. Keep paired multi-model experiments and other harnesses in their own comparison groups.

## Withheld round

Organizers can assess generalization in a separate trusted private copy. Keep the public `rounds/sphinx-002.json` unchanged. Prepare a separate `suite.json` and matching `images/manifest.json` with twelve authorized, disjoint advisory IDs and their verified inputs. Copy the round file to a new private file, change its `id` and `order_seed`, set `cohort` to `withheld` and set `cases` to the sorted new IDs. Freeze the independent grading inputs before collection. Verify provenance, redistribution rights and permission to send the briefs to the selected provider.

The same plan and report commands reject overlap with the public roster and keep round digests separate. Keep the private kit and reports within the authorized study until disclosure. A disjoint roster alone cannot establish lack of training exposure. The public kit includes no withheld cases.

For historical `sphinx-001` generation and reproduction use the [original kit](https://github.com/eden-dev-inc/cve/tree/c714bf3619b9d571f542e804cc6612cc40e93618/evals). Its reports remain readable with `read-report`.
