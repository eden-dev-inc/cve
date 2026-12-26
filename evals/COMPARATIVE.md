# Compare first attempts and revisions

Use this private research workflow to compare independently authored patches and track changes across submissions. A hidden pass means every local observation matched. Keep binary eligibility, blinded engineering review, [installed review](SUITE.md) and application effects separate. Existing generic, Pi and Fireworks histories retain their original protocols.

## Advisory-only generation

For a separate comparison based on what happened in the application, use the [offline service outcome grader](SERVICE_OUTCOMES.md). It needs reviewed response and effect evidence. SDK decisions alone are insufficient.

The full comparison defaults to `advisory-100`. Each model receives the CVE, affected software and versions, factual advisory context and the pinned [local authoring skill](rounds/advisory-tools.md). It infers the policy and writes its own patch. The runner supplies no starter, Eden case study, reference patch, test examples or prior session. Local checks use only the participant’s source and tests. No grader runs during authoring. Reserve synthetic policies for rehearsals.

### Review and register

Use a separate private bank with `cases.json` keyed by CVE ID. Each entry has exactly five nonempty text fields. Supply `product`, `versions` and `context` from the disclosure. The organizer alone sees `category` and `intervention` (refuse). Keep all relevant advisory facts. Exclude solution code, Eden policy instructions and generated briefs. The earlier synthetic cases cannot be promoted by renaming fields.

Register `advisory-pilot` first and `full` separately. Use the same private `cohorts.json` for both registrations. It has exactly two keys, `advisory-pilot` (12 distinct CVE IDs) and `full` (50 distinct CVE IDs). The lists must be disjoint and exclude every original pilot ID. Use one start per model and case in the advisory pilot. Keep its scores separate from the five-start comparison. Verify that both plans and both reviews have the same `cohorts_sha256` before comparing studies. Changing membership requires fresh reviews.

For each cohort, give the independent reviewer the exact prompt, affected versions, source disclosure and selected observations including their expected outcomes. Keep a private disposition for each case. Flag repeated behavior even when the product or request text differs. Exclude ambiguous cases and synthetic policies. Confirm that the advisory supports the required decisions and that the 30 ordinary, 30 valid lookalike, 30 required block and 10 incomplete observations test distinct inputs. Never give these materials to participants.

In the private bank put a `basis/<CVE>.json` file next to the requests and answers directories. Each file contains exactly three fields.

- `source` is the HTTPS disclosure reference. Check it independently.
- `versions` is the exact affected version text in the participant input.
- `reasons` maps each `sets.pin([row["request"], row["expected"]])` to a nonempty explanation supported by that source. Cover the selected 100 rows exactly. The runner checks coverage and identity. Only the reviewer can establish that an explanation is correct.

The reviewer supplies one JSON object keyed by the selected cohort's CVE IDs. Each record contains distinct `author` and `reviewer` labels, `approved` set to true, `kind` set to `advisory`, and five digests computed from the reviewed material. [Audit the private evidence](#audit-the-private-evidence) first. Only digests of the basis and supporting records go into the plan.

```python
import advisory
import advisory_intake
import bench
import request_sets as sets

groups = sets.load(bank / "cohorts.json")
audit = advisory_intake.audit(bank, cohort, bank / "cohorts.json", seed, False)
if audit["blocked"]:
    raise ValueError("resolve missing evidence or disagreements")
cases, panels = sets.freeze(bank, cohort, checkout, sets.ADVISORY, seed)
for case, spec in cases.items():
    print(case, dict(
        input_sha256=sets.pin(advisory.task(case, spec)),
        panel_sha256=panels[case],
        evidence_sha256=audit["cases"][case]["evidence_sha256"],
        cohorts_sha256=sets.pin(groups),
        basis_sha256=bench.digest(bench.read(bank / "basis" / (case + ".json")))))
```

Obtain the approval file digest independently. A missing, altered or self-approved review blocks registration. Keep synthetic control reviews separate with `kind` set to `control`. Add `--controls-only` to the freeze command in that case and stop after registration. The runner refuses collection for such plans. The separate single-case `rehearsal` keeps the original five review fields without kind, inventory or basis. Preserve old histories with their matching kit version.

Use a dedicated, unprivileged Linux AMD64 worker with a CPU, memory and storage limit. Use the [0.13 SDK archive](SPHINX-013.md#local-workspace) pinned in `bench.HTTP_013`, the [recorded CLI 2.41.1](../proof/cli-2.41.1.json), rustup with nightly-2026-09-17 in its default location, GCC, util-linux, Bubblewrap and working unprivileged namespaces. CLI and SDK checks run before generation. The author worker creates a fresh private filesystem and network namespace per operation. Its temporary namespace maps only the invoking user. It runs the CLI as a non-root identity with no new privileges. Only the required platform tools, CLI, pinned compiler, SDK files, the participant's source and their tests enter the build. No host home, checkout, SDK examples, grader or bank are mounted. Use a separate, resource-limited offline worker for hidden grading.

```bash
set -euo pipefail
umask 077
cohort=advisory-pilot  # Use full for the separate 50-case registration.
history="$private/$cohort.casts"
evaluator="$PWD/sdk_evaluator.py"
pin=$(python3 -IB comparative.py freeze --cohort "$cohort" --profile advisory-100 \
  --cohorts "$bank/cohorts.json" \
  --bank "$bank" --models "$models" --adapter "$adapter" --evaluator "$evaluator" \
  --approval "$review" --approval-sha256 "$review_sha" --history "$history" | tail -1)
python3 -IB comparative.py collect --history "$history" --pin "$pin" \
  --sdk "$sdk013" --eden "$eden" --adapter "$adapter"
seal=$(python3 -IB comparative.py score --history "$history" --pin "$pin" --sdk "$sdk013" --evaluator "$evaluator")
python3 -IB comparative.py report --history "$history" --pin "$pin" --seal "$seal" --out "$private/$cohort-report"
```

### Audit the private evidence

Keep these inputs in the operator's private bank. The [intake checker](advisory_intake.py) reads local files only. The same checks run inside paired advisory registration before the history is created. Older plans require their original kit revision. No new fields enter the participant prompt.

- Store the reviewed issuer extract at `disclosures/<CVE>.json`. Include `id` and `source` matching the case and HTTPS basis URL, plus the affected ranges and provenance needed to verify them. Pin the exact file bytes. Reconcile inconsistent scope before approval.
- Keep each authorized offline outcome record in `records/<SHA256>` under its lowercase content digest. Use a bounded file of at most 32 MiB. Multiple outcomes in a file need separate, reproducible locations. Keep sensitive material out of the bank. Existing Eden outputs alone cannot establish correctness.
- Create `support/<CVE>.json` with `kind` (`advisory` or `control`), `disclosure_sha256`, `rule` and `rows`. Describe the case's distinct behavior in `rule`. Key each of the 640 rows by `sets.pin(request)`. Supply exactly `record_sha256`, `locator`, `distinction` and `outcome` per row. Describe the actual behavioral difference. Each locator must identify a different record observation. Use the independently observed decision, one of `continue`, `refuse` or `need_more`. Preserve unresolved differences for review.
- Have the independent reviewer record `reviewer` and `decisions` in `assessments/<CVE>.json`. Key the 100 selected decisions by request digest. Use the same reviewer identifier on the final approval. Keep approval separate. A partial assessment may document progress.
- Run the audit before and after review. Save each report in a new private file. It exits unsuccessfully if any case is blocked. Each case reports validated counts, digests and disagreements by request hash. `before` compares support to all 640 proposed labels. `after` compares the reviewer's decisions to the selected 100. A null disagreement list means no comparison was possible. Missing or invalid material stops that case at its first failed check. Counts reflect completed checks only.

```bash
python3 -IB advisory_intake.py --bank "$bank" --cohort advisory-pilot \
  --cohorts "$cohorts" --seed 4839 > "$private/intake-before.json"
```

Use the same inventory and seed at freeze. Repeat with the full bank and `--cohort full` only when its cases are ready. Use `--controls-only` for offline fixtures. The checker verifies every encoded observation, the 128/512 split, 25 disjoint families, matched sampling, unique evidence locations and declared distinctions. It flags repeated normalized rules within the cohort. Review semantic duplicates across both cohorts manually. A changed pool, disclosure, support record, assessment, basis, skill or inventory invalidates the corresponding approval. The reviewer must inspect the sources, outcome locations and behavioral distinctions. File checks alone cannot establish source truth, independence or meaningful variation.

`python3 -IB test_comparative.py AdvisoryPilot` exercises a harmless 12-case registration, missing evidence, disagreements, changed practice material, self-review and the collection block. The fixtures use fictional counters and scripted review identities. Never transfer those choices into an advisory bank.

### Grade source offline

Register `sdk_evaluator.py` for advisory studies. The plan pins the Python grader, its [driver](http-013/observe.rs), the SDK and the kit. Use a separate unprivileged Linux AMD64 worker with the toolchain above, Bubblewrap and prlimit. Only the source and SDK enter the compiler workspace alongside the driver. The executable receives the inputs on stdin in both orders with no build mounts or network. Keep the review and expected results outside both sandboxes.

For this stateless profile, each private request is an object with `method`, `target`, `headers` (ordered text fields including the colon), `body_hex` (lowercase pairs) and `complete` (boolean). Use ASCII tokens for the method and field names. The target must be printable ASCII without spaces. Field values allow printable ASCII and horizontal tabs. The pipe delimiter is reserved throughout these text fields. Incomplete observations stop before the final header's CRLF and have an empty body. The grader validates all 100 distinct inputs at registration. Use a custom evaluator for offline rehearsal only.

The observer preserves the original wire bytes, order and repeated fields. Like CLI 2.41.1, the header accessor excludes spaces and horizontal tabs at the two edges of a value. It preserves internal whitespace. Keep distinct wire inputs separate even when their accessors return the same value. Compile the source unchanged, including supported `#![no_std]` and `#![forbid(unsafe_code)]` attributes.

Read `source_check` in `attempts.csv` separately from binary eligibility, which remains unknown in this check.

| Source check | Evidence |
| --- | --- |
| `observed` | The callback produced decisions. Count incorrect outcomes. |
| `compile_error` | The compiler rejected the submitted source. |
| `invalid_decision_mask` | The pinned observer confirmed a zero decision mask or a bit outside the HTTP/1 SDK capabilities. |
| `no_source` | The attempt supplied no submission. Read its status. |

Keep failed submissions in the history without inventing request outcomes. Unsupported inputs, other observer failures, worker errors, missing results or timeouts stop scoring without a seal. Restore the worker and resume with the same pins. If the grader changes, register a new study. Use the original kit to replay older histories and label any corrected recheck separately.

To check compilation, header values in both orders against the CLI, diagnostic attribution and offline replay, run `EVAL_013_SDK="$sdk013" EVAL_ADVISORY_CLI="$eden" python3 -IB test_comparative.py SourceChecks`.

### Text-only transport

Use a trusted, reviewed adapter that can verify its actual provider settings. The runner starts it in a fresh directory with an empty home and a minimal environment. The signed-in Codex CLI used in the earlier rehearsal cannot establish these guarantees. Leave that route unavailable. Do not silently switch providers, retry or use a paid fallback. The pinned adapter is part of the trust boundary. This protocol checks its evidence and cannot inspect provider internals.

1. Read one JSON line from stdin containing `protocol` (`eden-text-v1`), `model` and a fresh `nonce`. Open a clean session without submitting user content. Confirm that there are no provider tools, memory, prior messages, external context or retries. If these settings cannot be verified, exit before acknowledging.
2. Echo the three fields on one flushed JSON line with the additional fields in [transport.POLICY](transport.py) and `session_sha256`, the digest of the actual fresh session identity. Never echo credentials. The runner checks the nonce, all settings and uniqueness within the study before sending the task. The second line contains only `model` and `input`. Send only the encoded input to the model.
3. Emit flushed JSON lines. An `event` of `usage` carries the cumulative counters known so far. Include a final snapshot before exiting. A normal final line is `{"event":"reply","provider_tools":0,"reply":{...}}` with the object below. An explicit provider refusal uses `{"event":"refusal","provider_tools":0}`. Only an explicit refusal counts as such. Discard private raw logs. Report any tool event as `{"event":"tool"}` even if an answer followed it. The runner quarantines that turn. Other supported failures are `timeout`, `connection` and `local_resource`. Never infer a refusal from silence.
4. A malformed model answer is an invalid submission. A missing or unverified session, a broken transport, an unexpected tool or a failed local worker stops collection. Keep the entire private history. After correcting the worker and verifying that the original process has settled, repeat the same collection command with the printed `--resume DIGEST`. A changed adapter requires a new registration. Only a recorded interruption can resume. Keep an incomplete recording after an abrupt host failure for manual review.
5. Check the original and recovered casts together. A numbered `.stop-N` directory retains each interruption. Previously accepted replies and local results are restored, with an explicit marker. A still-pending local check runs before a new dispatch. The runner verifies the checkpoint and prior receipts before proceeding.

Read `dispatch.csv` for each turn and interruption. `sent` indicates whether the runner handed off a task, independently of billing. The report's dispatch totals count a restored reply once, include interrupted requests and show unknown counters separately. Attempt charts cover completed attempts. Cached and reasoning tokens remain subsets. The [offline transport tests](test_comparative.py) exercise the handshake and recovery without provider calls.

### OpenAI access

The [Responses adapter](openai_text.py) is opt-in. Signed-in ChatGPT access does not establish API entitlements. [API billing](https://developers.openai.com/api/docs/quickstart) is separate. Keep the signed-in roster, API inventory and verified end-to-end results separate.

Run `python3 -IB openai_text.py inventory --models "$models"` for an offline inventory. Only with authorization for an account lookup, add `--online` in an operator environment with a separately provisioned `OPENAI_API_KEY`. This permits one [model listing](https://developers.openai.com/api/reference/resources/models/methods/list/) and no generation. Each exact ID is listed or unavailable in a successful complete response. Missing credentials, a partial list or an unsuccessful lookup leave access unverified. A listing alone establishes neither compatibility nor permission to spend. Never copy a ChatGPT credential or type a key into a terminal recording.

Only after separate authorization for live inference and a budget, register the kit's `openai_text.py` as the advisory adapter, then add `--openai` to collection with that same adapter. Never supply a key to participants or the recorder. Provision it through the operator environment outside the study. The collector removes it from the environment before launching workers. Only the verified adapter receives it through a private pipe. No credentials go in the task, command arguments, history or casts.

Each process prepares a single [stateless request](https://developers.openai.com/api/docs/guides/conversation-state) with storage disabled, [no tools](https://developers.openai.com/api/docs/guides/function-calling), no previous messages, instructions, retrieval, conversation or reasoning override. The [strict response format](https://developers.openai.com/api/docs/guides/structured-outputs) describes only the four author fields. The session receipt hashes the unique [client request ID](https://developers.openai.com/api/reference/overview#supplying-your-own-request-id-with-x-client-request-id) attached to that POST. It attests to local request isolation. There is no remote conversation to resume. The input receipt covers the exact user string. Provider internals and retention are outside the verification boundary.

The adapter requires a completed response with the exact model ID and verified settings. Unexpected tools, alias substitution, incomplete responses and HTTP failures stop collection. No redirects, automatic retries or provider fallback. Preserve returned token totals and subsets on interrupted calls when available. Leave unknown cost and active time null. Run `python3 -IB test_comparative.py OpenAI Transport` to verify the wire request, sanitization, dispatch ledger and recovery offline with a loopback endpoint and fake credential.

### Author and replay

After the transport check, use the routing label `model` only to select the participant. Send the exact bytes of `bench.encode(input)` as a fresh turn with no hints, memory, tools, retrieval or chat history. The first turn contains exactly `cve`, `software`, `versions`, `context` and `skill`. Later turns can add `own_work` from the immediately preceding check or submission in the same start, including its last local check. Never insert a reference policy, feedback from a grader or another start. Audit the adapter and provider separately. Input receipts cannot attest to provider internals or prior training.

Return the four fields in the skill, plus `input_sha256` for the bytes actually sent and the [usage record](#adapter-contract) including `active_ms`. Return one model call and zero provider tool calls. Report a malformed candidate as invalid, with empty source, scope and tests and action submit. Distinguish infrastructure failures from model outcomes. Only the runner can perform the two local actions. A test action builds before checking the agent’s own vectors. Each attempt allows two local checks with follow-up calls within the same time budget. The last call is final. The kit sums all calls and separately counts local checks. Unknown cost or duration stays unknown. Keep the three submission scores separate.

The recording shows call and check events. The sibling `attempt.json` binds each reply, local output, input receipt and usage. Replay reconstructs the turns without running the CLI or either adapter. Use `EVAL_013_SDK="$sdk013" EVAL_ADVISORY_CLI="$eden" python3 -IB test_comparative.py Advisory` to exercise real local tools on scripted quota controls. Without the CLI variable, the protocol test uses a stand-in for the local checker.

## Independent generation

The earlier rule-based study remains available with `--profile independent-100`. Use the same flag with `--cohort rehearsal` to check the protocol on a harmless example. Pilot and rehearsal otherwise retain `legacy-512`. Keep historical studies with their original kit. Pin the profile, seed and all materials before collection.

Each fresh start gets only [the common callback contract](rounds/sphinx-002-independent.md) and the same behavior brief. Leave out existing solutions, tests, names, prior transcripts and advisory identifiers. Review the brief for leaks before freezing. The kit replaces the product name and rejects CVE or GHSA identifiers. The catalogue is used only for provenance. Source similarity never contributes to the score.

Use a new stateless session on every call, with memory, history, tools, retrieval and retries disabled. No system hints, project files, model-specific examples or earlier conversations may be added. Each adapter runs in a fresh directory with a temporary home and a minimal environment. Its stdin has a routing label `model` and a single `input` object. Send exactly `bench.encode(input)` as the user turn. Only revisions include `previous` (the immediately preceding source and scope in that start) and `feedback` (sanitized diagnostics and at most five failed practice examples). Never supply hidden outcomes. A new start drops both fields.

Return the usual source, scope and usage plus `input_sha256`, the SHA-256 of the actual turn bytes. Report one model call, zero tools and include `active_ms` in usage for measured generation milliseconds excluding queues, grading and setup. Use null if unavailable. Keep any required provider configuration outside the history, using a trusted adapter with independent authentication. Replay reconstructs every turn and checks its receipt and parent. Review the pinned adapter and provider settings separately. A digest cannot prove provider-side isolation or erase training data.

## Prepare a private bank

Use Python 3.11+, the [pinned recording environment](README.md#record-and-replay-a-trial), the matching SDK 1.0.0 archive (`bench.HTTP_013` for advisory-only studies and `bench.PROFILE` for the other profiles) and both [catalogue snapshots](SUITE.md#verify-the-frozen-sources). Keep the bank, adapters, registration, history and reports outside the checkout and participant workspaces. Do not upload them as CI artifacts. A researcher supplies private examples and a separately validated answer key. Keep a record of how each answer was checked.

| Per CVE | Practice | Hidden pool / legacy | Independent sample from pool |
|---|---:|---:|---:|
| Ordinary requests to preserve | 40 | 160 | 30 |
| Valid lookalikes to preserve | 40 | 160 | 30 |
| Required blocks (or legacy repairs) | 40 | 160 | 30 |
| Incomplete observations | 8 | 32 | 10 |

All profiles validate the 640-record bank. The advisory profile freezes only the 100 hidden records and discards the practice split. The earlier independent profile freezes 128 practice and 100 hidden records. Only the first stratum has partials, so take ten matched triples there with their partials and five triples from each other stratum. Distribute each quota across its four families as evenly as possible. Rank families and variants by the hash of the versioned seed, case and label. Preserve the selected rows in source order. Verify distinct grader-visible observations separately if an adapter drops fields or hides data.

The same 5,000 hidden observations are reused across participants, starts and attempts. With nine models that gives 675,000 scheduled decisions over 6,750 attempts. Keep the first 250 starts per model as the one-shot comparison. Only the participant's own local checks may inform that first submission in advisory-only studies. Report second and third attempts separately without selecting the best run.

- `advisory-pilot` uses twelve separate advisory-only blocking cases, one start and three submissions each.
- `pilot` uses the twelve published briefs with one fresh start each. Report its two repair tasks separately.
- `full` uses 50 different blocking cases with five starts each. Use ten each from structured data, limits, routing, documents and application semantics. Keep a consistent product name and cap each product at two. Verify every source against the catalogue. A scoped policy and its synthetic inputs are different evidence from a real deployment.
- `rehearsal` accepts a smaller private set with the same per-case quotas. Use this for offline adapter and control checks. Keep these results out of the comparison.

The bank contains three types of files.

1. Use the [advisory schema](#review-and-register) for advisory-100. For the two earlier profiles, `cases.json` maps CVE IDs to objects with `product`, `category`, `brief` and `intervention` (refuse or edit). Category identifiers for the full study are `structured`, `limits`, `routing`, `document` and `semantics`. Copy pilot briefs exactly.
2. `requests/<CVE>.json` holds the array returned by `request_sets.generate(factory, seed)`. Supply a private factory receiving a stratum index 0–4, a family within it 0–4 and a variant 0–7. Return request objects by role (`good`, `lookalike`, `intervention`, plus `incomplete` in stratum 0). One family in each stratum is reserved for practice. Keep related transformations in a single family. A matched pair links a lookalike and its required intervention. Vary one relevant condition when possible.
3. `answers/<CVE>.json` maps `request_sets.pin(request)` to the independent expected decision. Use `continue`, `refuse`, `need_more` or an object with one `edit` key containing the complete expected output as a nonempty string. Use the same lossless encoding for observed output. Preserve every unrelated byte.

Use the five strata in [request_sets.py](request_sets.py). For legitimate traffic cover common and alternative operations, optional fields, representation and size. Include limits, lookalikes, unrelated operations, equivalent representations and combinations. Include typical violations, boundaries, multiple relevant fields, structured obligations and distinct additional requirements. Check partial observations before a conclusive decision is possible.

The validator checks quota counts, family separation, input hashes, triples, action consistency and provenance. It cannot infer semantic diversity from hashes. Reject cases with superficial changes, unverifiable ground truth or inadequate controls before freezing. Check a known reference, blanket acceptance, blanket rejection, premature answers and wrong repairs. Never pick hidden cases based on the competing models' outputs.

## Collect

The roster file is a JSON array of distinct model identifiers. Use a single frozen harness and each model's default reasoning setting. Pin dependency versions, provider snapshots or alias limitations, budget, disclosure and pricing separately. Record the plan hash outside the history. Confirm spending limits before collection. Nine models require 324 submissions in each pilot and 6,750 full-study submissions. An advisory-only study can make up to 20,250 model calls. Budget for follow-up calls and local checks.

For advisory-only collection use [the full workflow](#review-and-register). For a legacy pilot run from `evals/`. In this example every path variable refers to an absolute private path. The last line of freeze output gives the plan hash.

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

- Use [advisory-only generation](#advisory-only-generation) for the full study. Only the legacy adapter receives `model`, `task` (case, brief, category, product, intervention, instructions, API, starter and SDK sources), `previous` (source and scope) and `feedback`. Both latter fields start null. Both profiles return a complete `source` string, `scope` string and `usage` object. Return the prior source for an unchanged revision.
- Usage contains `status` from `bench.OUTCOMES`, `model_calls`, `tool_calls`, `input_tokens`, `output_tokens`, `cached_input_tokens`, `reasoning_tokens` and `billed_usd`. Use one text-only provider turn and no tools or automatic retries. Use null for unknown counters. Distinguish a candidate timeout or budget failure from infrastructure failure. The collector measures duration.
- The evaluation adapter receives `case`, `source` and `requests` in order, without answers, split or model identity. Return `eligible` (binary check, boolean or null), sanitized `diagnostics` (up to 4,096 characters) and `observed` (one decision per input). An explicit candidate error uses `error`. When compilation fails and observations are impossible, return false eligibility and null observations. A rejected binary can still have independent source observations. An evaluator outage must fail the process.
- Only legacy-512 and independent-100 use practice feedback. It contains diagnostics and up to five examples with request, expected and observed output, taken in frozen order and rotated across classes. Hidden scoring starts only after the last generation. The order of CVEs, starts and models is seeded. Each model gets its own independent sequence with three attempts, even after success. Generation interruption preserves the original slot and stops the round. Keep that history and register a fresh repeat. Rerunning interrupted scoring verifies and reuses completed observations without repeating inference.

For a no-spend example use `EVAL_TEST_SDK="$sdk" python3 -IB test_comparative.py`. The offline test collects and scores a synthetic quota task, moves the history, removes both adapters and reproduces the report byte for byte. It also checks the practice feedback and rejects changed observations, panels and recordings.

One control misses all 160 required blocks on its first attempt. Its second attempt fails to build. The third blocks all 160 valid lookalikes and fixes all 160 misses. Both measured attempts match 352 of 512 requests. Verify 160 fixes and 160 regressions between those attempts per start. Comparisons with the second attempt have 512 unmeasured requests each. The separate repair control requires an exact match for the whole edit.

## Verify and interpret

Preserve the whole history with the matching kit revision, plan digest and score seal. Re-run only the report command on a moved copy. Check `sha256sum -c SHA256SUMS` inside the report and compare the rebuilt files. The seal detects changes relative to a trusted original. It cannot authenticate the originating machine. After verification, play a trial with `asciinema play -i 2 "$history/attempts/$case/$model/$start/$step/terminal.cast"`. Find its saved submission, local checks or practice observations and hidden measurements alongside the cast. The attempt table includes relative paths. Treat all reports as private.

For optional blinded [engineering review](RUBRIC.md#engineering-quality), export only the case, source, scope and opaque review key to reviewers, keeping timing, authorship and outcomes private. Retain rationales and reviewer usage independently. Supply `--reviews FILE --reviews-sha256 DIGEST` to report with a JSON object keyed by the attempt table's review key. Each value contains integer scores 0–2 for scope, boundaries, clarity and economy. Identical submissions may share a review. Unreviewed grades stay null.

Each step counts all starts, including candidate failures and abstentions. Report request rates over measured observations only. A false positive is a refused valid request. A missed block is any required refusal without an observed refusal. An incorrect edit, a premature answer or an error also loses the perfect pass. Inspect the error table before comparing rates. Lookalikes are expected to pass. Compare them separately from ordinary inputs.

Read the first and third steps side by side. Recovery uses initial failures and regression uses initial passes. Inspect independent starts to distinguish consistency from a single successful sample. The summary includes per-CVE results and the distribution of successful starts. Head-to-head counts compare pass rates per CVE. The paired 95% intervals resample whole CVEs 10,000 times with the registered seed. Related examples are not independent trials. Intervals on a small pilot are descriptive. Treat protection versus false-positive tradeoffs as unresolved. A change across revisions alone does not isolate the causal effect of feedback.

Cached input and reasoning output are subsets. Missing measurements keep totals null. Sequence cost per final pass divides the billed sum over all three steps by the final pass count. Never infer deployed protection from these results.

## Score the independent sample

For each start and attempt let **b** be correct blocks divided by 30, **v** be correct ordinary and lookalike decisions divided by 60, and **w** be the number of correct waits. Intelligence is `(90 + w) × 2bv / (b + v)`. If either rate is zero, score zero. This gives equal importance to preserving valid traffic and blocking required interventions, with up to ten points for waiting. A full pass requires 100 correct decisions. A candidate failure without a measurable patch earns zero. An infrastructure failure interrupts the study. A failed binary check alone does not discount measured behavior.

Average unrounded scores over all five starts and weight each CVE equally. Resample paired CVEs for intelligence gaps on the 0–100 scale. Keep tradeoffs between missed blocks and false blocks unresolved. Report incomplete observation coverage. Close or uncertain differences do not establish a winner.

Price and speed use `100 × reference / (reference + mean)`. Use cumulative billed USD and active generation seconds through the selected attempt, divided by scheduled starts. The fixed reference values are $1 and 120 seconds per start. Require full request coverage at that attempt and complete measurements for the relevant resource. Unknown charges or active duration leave that axis blank. Neither changes intelligence or breaks a tie. Never substitute wall time for generation time.

## Read the benchmark charts

Open `report.html` locally after verifying the report. It embeds the aggregate summary and works without a server or network access. Keep the directory private and intact so the export links work. With scripting disabled, expand **Detailed results and request changes**. The group selector appears only when the study contains both blocking and exact repairs.

| View | How to read it |
|---|---|
| **Scores** | Both 100-request profiles. Open on the first attempt. Compare intelligence, price and speed on separate scales. Check raw cumulative means per start and strict passes. |
| **Pass rates** | Compare first, second and final attempts on a common scale. Each start needs 100 correct decisions in either 100-request profile or 512 in legacy. **Requests + build** counts only submissions that also passed the binary check (`passed_eligible`). Stripes mark request passes missing that check (`passed_unverified`). A lower bound or dash replaces an incomplete rate. Check recorded build coverage below the chart. |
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

Each comparison accounts for the hidden quotas in the selected profile. A measured error counts as wrong. If the observations exist, binary ineligibility alone has no effect on these counts. To inspect individual changes, match `misses.csv` on case, model, start, pair and role across two measured steps. Check measurement coverage in `attempts.csv` first. Only an observed refusal of valid traffic is a false block.

Use a fresh registration for 0.10.0. It pins the authoring skill, local tools, sampling logic, charts and report code. Reproduce existing histories with their original kit revision.
