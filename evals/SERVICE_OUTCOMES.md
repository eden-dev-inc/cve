# Compare offline service outcomes

Use this separate profile to compare independently generated patches by what happened in the application. Run it after collecting authorized, de-identified observations offline. No patch runs here. The grader makes no network calls and supplies no feedback to a participant. Keep prior [decision studies](COMPARATIVE.md) on the kit version that created them.

## Try the inert example

From `evals/`, activate the pinned [recording environment](README.md#record-and-replay-a-trial). Use a fresh private directory outside the checkout. Record the evaluation shell and retain its receipt with the history.

```sh
umask 077
work=$(mktemp -d)
python3 -IB test_service_outcomes.py --example "$work/demo"
review=$(sha256sum "$work/demo/review.json" | cut -d' ' -f1)
history=$(sha256sum "$work/demo/history.json" | cut -d' ' -f1)
python3 -IB service_outcomes.py "$work/demo" --review-sha256 "$review" --check-panel
python3 -IB service_outcomes.py "$work/demo" --review-sha256 "$review" \
  --history-sha256 "$history" --out "$work/report"
(cd "$work/report" && sha256sum -c SHA256SUMS)
```

The example generates fictional stationery orders. Its checksums come from the example itself. Use independently retained digests for research. View `report.txt` over SSH or open the standalone `report.html` locally. Both show the full roster in the declared order, then the same results per CVE. The checksummed `summary.json` includes each start, patch identity and counts per sampling group. Never publish private histories or give a participant the report.

| Synthetic result | Preservation | Remediation | Score |
|---|---:|---:|---:|
| First A, rejected the entire mixed order | 70/71 | 30/30 | 99.29 |
| First B, returned an error after an extra mailing | 71/71 | 29/30 | 98.31 |
| Revision 1 of A and B, different acceptable results | 71/71 | 30/30 | 100 |
| Revision 2 of B, missing one final observation | Unknown | Unknown | Unavailable |

The first submissions trade one outcome against the other. Report both without choosing a winner. This demonstration cannot establish model performance. Run `python3 -IB test_service_outcomes.py` to check rejection, incomplete coverage and repeatability.

## Freeze the private panel

Keep the reviewed panel and review receipt outside the generation workspace. A distinct reviewer verifies the selected requests, acceptable alternatives, scope, deployment identity and baseline effects from the original records. Use the [independent sampling and cohort requirements](COMPARATIVE.md#review-and-register) for the pilot and full study. Keep the source records, independent approval, sampling review and actual model collection receipts. This importer checks the selected 100 records per CVE. It cannot authenticate the reviewer, determine whether two differently encoded requests are equivalent, verify access to the original service or independently attest to an effect.

All files are UTF-8 JSON with unique keys. File digests are lowercase SHA-256 of the exact file bytes. Use the generated demo to inspect the complete field layout. The trusted organizer supplies two pins separately from the history.

1. Before generation, save `panel.json` and have the independent reviewer freeze `review.json`. Record its SHA-256 separately. Run `--check-panel` with this digest and require a reviewed panel, supported baselines and independent sampling approval before model collection. The command also accepts clearly marked synthetic controls for rehearsal.
2. After observation, freeze `history.json` and retain its SHA-256 in the independent run log. Pass both pins to score against a fresh output directory. Reproduce from the same kit and compare the entire report directory byte for byte. Never update a trusted digest to make an unexpected change pass.

### Review and sample fields

- `review.json` has `author`, `reviewer`, `kind` and `panel_sha256`. Use distinct public identifiers for a `reviewed` study. For `controls-only`, use a null reviewer. The panel repeats the kind.
- `panel.json` has `profile` set to `service-outcomes-v1`, `kind`, ordered unique `models`, `starts` (one for the pilot, five for the full study), `mode`, `actions`, `environment_sha256` and `cases` keyed by CVE. Pin the operator build, supported SDK, permissions, authoring skill and collection settings together in the environment manifest. Block supports Continue, NeedMore and Refuse. Sanitize adds Edit. Register separate panels and reports per mode.
- Each case contains `service` with `product`, `version`, `build_sha256` and `configuration_sha256`, plus exactly 100 `samples`. Each sample includes `group`, `request_sha256`, `initial_sha256`, `preserve`, `refuse`, `forbidden` and `baseline`. Bind the complete private request and fragmentation schedule to the request digest. Retain the exact starting state. Use 30 good, 30 lookalike, 30 intervention and 10 incomplete samples. The last group follows a partial delivery through its final fragment. Each input appears once per CVE.
- `preserve` lists complete acceptable results for the intended operation. `refuse` lists safe alternatives that lose the operation, allowed only on a request with documented harm. `forbidden` names each distinct harmful effect demonstrated on that input. Use both preservation alternatives and forbidden effects on mixed requests. At least one result is required. Good and lookalike requests have no forbidden effect. Intervention requests require one or more.
- Each result contains final integer `status`, lowercase `headers` mapped to strings, `body` as JSON, `state` as an object, integer `deliveries` and `early_deliveries`. Record the exact relevant response and legitimate final state, including required changes. Freeze any normalization or projection in the reviewed configuration. Preserve types and the difference between missing and zero. Enumerate complete alternatives for permitted variation. Never mix fields from different alternatives. Partial samples need a count before the last fragment and zero for an approved result. Use null for other samples.
- The unpatched `baseline` and each candidate row contain `sample_sha256`, boolean `complete` and `healthy`, `result` and `effects`. The sample digest is SHA-256 over `bench.encode` of the object with `cve`, `service`, `group`, `request_sha256` and `initial_sha256` from the observed run. The collector must derive these fields from actual execution. `effects` lists all distinct unwanted effects across the trace, including those preceding an error. An empty list is a measured absence. Set `complete` false if observation is incomplete. An application error with a complete trace can be graded. A failed observation environment has `healthy` false.

### Pair candidate observations

`history.json` has the frozen `review_sha256` and a `trials` array. Each trial contains `cve`, `model`, one-based `start`, `attempt` (1, 2 or 3), the submitted `patch_sha256` and `trace_sha256`. Store each trace beside it as `<trace_sha256>.json`. The trace repeats the first five identity fields, `review_sha256`, `mode`, `actions` and `environment_sha256`, plus an array of `rows`. Preserve independent records binding those identities to the exact patch and observations.

An omitted scheduled trial, null trace digest, missing candidate row, null baseline, unconfirmed baseline, unfinished delivery or unhealthy environment leaves observations unknown. Missing or changed files named by a digest, unexpected identities, extra or duplicate rows, and malformed projections reject the import. Preserve the original archive for investigation.

## Read the score

**Preservation** counts intended operations that matched one whole preservation alternative, including delivery and state, without an additional unexpected effect. A lost or incorrectly altered operation counts as a false positive. **Remediation** credits each demonstrated effect absent from a complete trace with an acceptable preserved or safely refused result and no unexpected effect. Residual effects and removed effects with unacceptable results are reported separately. A mixed operation can succeed on one measure and fail the other.

Pool the fixed starts within each CVE and submission. Let P and R be the two exact fractions. The score is `100 × 2PR / (P + R)`, with zero for two zero rates. Average the unrounded CVE scores equally. Average each displayed rate the same way. Counts sum across cases. A missing observation or empty denominator withholds the affected score and its aggregate. Only perfect counts can display 100. Compare each revision against its first submission using the same panel. Cost, speed, token usage, builds and installed qualification remain separate.
