# Compare models privately with Fireworks and Pi

For the separate 34-case OpenCode comparison, [verify the December 31
results](research/2026-12-31/README.md) or [try the invented example](OPENCODE.md).
The Pi commands below apply to the twelve-case study.

Run one to three independent studies in parallel. Each gets one frozen Sphinx 0.13 round, the same 12 cases in the same order, three repetitions per case and a separate 36-row report. A neutral check runs outside the score. Only the [independent installed review](PI.md#independent-review-and-comparison) can award Tier 2 credit.

**Keep everything private.** This profile labels reports internal. Keep the configuration, task outputs, provider receipts, reports and comparison outside the repository. Check the account's permitted region, model terms and data permissions before using inference. An internal label does not grant permission to share results.

## Rehearse and estimate without a key

Use Linux AMD64, Python 3.11 or later and Node.js 24.22.1. Use the same Python patch version throughout the study. The lockfile pins Pi 1.10.0. From `evals/`, set `SDK` to the local [0.13 SDK archive](https://raw.githubusercontent.com/eden-dev-inc/cve/dba977e60d727accddd9e86430db0d7b760b9001/sdk/releases/1.0.0/eden-epatch-sdk-1.0.0.tar.gz). Use a new private directory for each run. [Install and activate the recorder](README.md#record-and-replay-a-trial) before rehearsal or collection.

```bash
umask 077
WORK=$(mktemp -d)
npm ci --ignore-scripts
python3 -IB bench.py fireworks rehearse --sdk "$SDK" --out "$WORK/dry"
python3 -IB bench.py fireworks status "$WORK/dry"
asciinema play -i 2 "$WORK/dry/study-0.casts/CVE-2021-43798-1.cast"
python3 -IB bench.py fireworks estimate --config examples/fireworks.json
```

After dependency installation, these commands work offline. Expect three distinct study IDs, 108 synthetic rows and three reproduced reports. The [example](examples/fireworks.json) uses invented routes and prices. It works for estimation only. Estimates use millionths of a US dollar. Divide by 1,000,000 for USD. The study estimate reserves the whole roster, rounding each attempt up separately. The neutral probe estimate is additional.

## Prepare the private configuration

Copy the example to `$WORK/models.json`. Keep one entry per study. Replace the example fields using the operator's verified snapshot and pricing records.

| Field | What to supply |
| --- | --- |
| `alias` | Unique neutral label such as `study-one`. It appears in the report. |
| `request_model` | Exact `accounts/OWNER/models/ID` or `accounts/OWNER/routers/ID` sent to the provider. |
| `response_model` | Exact expected model resource in the response. The router and returned model may differ. |
| `revision_sha256` | Digest of the immutable model revision or its canonical provider reference, consistent across aliases. Use a dated provider attestation linking the route to that revision for the entire study. |
| `valid_until` | UTC expiry in `YYYY-MM-DDTHH:MM:SSZ`. Allow the entire study window and time for registration. The runner rejects sends at or after this instant. |
| `context_tokens`, `output_tokens` | Verified capacities. At least 65,536 context and 16,384 output tokens. |
| `pricing` | A neutral source label, effective date and five [Pi rates](PI.md#estimate-and-register) in USD per million tokens. Keep the original tariff privately. |
| `max_usd` | Approved limit for this lane, covering all 36 attempts at the full reserved cost. The probe has its own cap. |
| `exposure` | `unknown`, `possible`, `known` or `none_declared` for prior exposure to the public cases. |

Run `python3 -IB bench.py fireworks estimate --config "$WORK/models.json"` after edits. The `missing` list identifies empty fields. An empty list alone cannot validate a mapping. A routing name or training base cannot establish which weights served a request. If a snapshot cannot be confirmed, keep the study in preparation. Have a second person check the dated mapping, prices, region and limits and record the SHA-256 of the exact configuration bytes as `CONFIG_PIN`.

Check `cap_covers_study` for each lane. A null value means the operator has yet to set the cap. The kit checks each cap before the paid probe, at registration and at launch. Each lane requires more than nine hours of mapping validity at launch for 36 sequential attempts of up to 900 seconds. The neutral probe requires an additional 120 seconds. Lanes run in parallel. Leave extra time for registration and startup. If the mapping changes or the window expires, obtain a new reviewed configuration before collecting. Keep the old registration and journals.

Assign blinded reviewers before launch. They must assess every submitted source, including those that fail to build or install. The [review format](PI.md#independent-review-and-comparison) covers the rating digest and confirmed installation failures. A missing receipt or grader outage keeps the comparison pending.

The shared request uses [Chat Completions](https://docs.fireworks.ai/api-reference/post-chatcompletions), temperature 1, top-p 1, top-k 0 and low reasoning. The request specifies a [cache isolation key](https://docs.fireworks.ai/guides/prompt-caching#resetting-or-isolating-cache-state) unique to the study and trial, reused only within the trial. Verify effective provider behavior separately. Each trial retains the [Pi limits](PI.md#common-limits), including 16,384 total output tokens across all calls. Changing these settings requires a new round.

## Probe once per approved model

**This command incurs charges.** Use an authorized account with a provider-side limit. Expose `FIREWORKS_API_KEY` only to the inference command via the operator's private environment. Keep it out of the configuration and command line. Set `PROBE_USD` to the approved combined probe ceiling in dollars.

```bash
python3 -IB bench.py fireworks probe --config "$WORK/models.json" \
  --config-sha256 "$CONFIG_PIN" --max-usd "$PROBE_USD" --out "$WORK/probes"
```

Each probe reads a fresh random value, writes two harmless files and returns `OK`. The ceiling per probe is 120 seconds, five model calls, three tool calls, 32,768 total input tokens and 4,096 total output tokens. No advisory or private fixture is supplied. A greeting cannot replace this check. Keep all probe records, including incomplete probes. A failed check stops registration.

## Register and launch

Ask the organizer for the frozen Fireworks round. The [organizer preflight](SPHINX-013.md#freeze-a-round) uses `--review-inputs` and `--fireworks --freeze`. Set `ROUND` to the resulting JSON file. The researcher needs the round, public SDK and approved kit revision. Keep the original image, evaluator and installed evidence with the reviewer.

```bash
inputs=(--config "$WORK/models.json" --round "$ROUND" --sdk "$SDK")
python3 -IB bench.py fireworks plan "${inputs[@]}" --config-sha256 "$CONFIG_PIN" \
  --probes "$WORK/probes/probe.json" --out "$WORK/plans"
```

Planning is offline. It replays the probe journals and creates `plan-0.json` and one additional plan for each additional model. Register each study ID, plan digest, common round digest, exact index digest and UTC timestamp independently before generation. The organizer checks the primary registration and the limits and supplies `REGISTERED_PIN` for `index.json`. A local checksum cannot prove that a registration was first.

**The run command incurs charges.** After registration, supply the key privately for this command only.

```bash
python3 -IB bench.py fireworks run "${inputs[@]}" --plans "$WORK/plans" \
  --registered-sha256 "$REGISTERED_PIN" --out "$WORK/run"
```

The runner checks the original configuration, plans, runtime and offline calibration before consuming the registration. Each study runs its trials serially in fresh Pi sessions. The studies run concurrently. Pi can read the supplied task files and write the requested source and scope note. It has no shell, evaluator, Registry access or publishing tool. The runner never executes generated source.

## Inspect, retain and reproduce

```bash
python3 -IB bench.py fireworks status "$WORK/run"
python3 -IB bench.py pi-report --round "$ROUND" --sdk "$SDK" \
  "$WORK/run/study-0" --out "$WORK/replayed-0"
diff -r "$WORK/run/study-0/report" "$WORK/replayed-0"
```

Keep each private `study-N.casts/` beside its corresponding `study-N/`. Each [history](README.md#keep-and-restore-a-private-history) includes the plan, completed attempts and any finished report. To verify a relocated copy, replace `"$WORK/run/study-0"` above with `--history "$WORK/run/study-0.casts"` and use a fresh output. Use [the case and trial number](PI.md#find-a-recording) to find a recording. Each neutral probe also writes `probe.cast` beside `calls.jsonl`. The planner checks both before registration. Preserve partial files on interruption.

Repeat the reproduction for each study. Inspect the checksummed HTML, `summary.json` and all 36 rows in `trials.jsonl`. Retain the original source, scope and `attempt.json` for each trial. Record input tokens including hits, cached tokens as a subset, total output including reasoning, elapsed time, code size, stop reasons and cost basis. An absent reasoning counter stays unknown. This profile assumes no separate cache-write tariff and refuses nonzero write counts. Use the ordinary input rate for the two unused write positions under that assumption. Report provider invoices separately from estimates.

The private `journal-N/` files sit beside the studies. A dispatch entry is flushed before each send and matched to a response digest and native usage. Transport records contain digests and counters. They omit headers, transcripts and reasoning text. An unmatched entry means a request **may** have been billed. Keep the registration, start marker and original journals. Reconcile any unknown charges independently. A stopped, incomplete or unreviewed study is ineligible for ranking.

The `first_request_sha256` field covers the first serialized request after removing only the model ID and per-trial cache key. The neutral probes must agree before registration. Comparison rejects different starting requests for the same case. Later messages can differ as models choose their own tool calls. The task digest separately covers all files available through those tools.

`status` inspects all planned slots without sending anything. Undispatched rows after a budget stop have zero cost. An unfinished slot stays pending with unknown cost. No request is retried automatically. A new replication requires a fresh registration. Compare only independently reproduced and [reviewed](PI.md#independent-review-and-comparison) studies from the same frozen round. Keep the comparison and each report private until explicitly cleared.
