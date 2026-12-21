# Sphinx patch generation evaluations

Can an agent produce a precise defensive patch for a known CVE while preserving ordinary operations? This research pilot uses the Eden catalogue's `cve/<id>/http-request-filter/src/lib.rs` layout, a [single prompt](PROMPT.md), an [authoring skill](skills/eden-patch-author/SKILL.md) and an [Eden CLI and Sphinx skill](skills/eden-cli-sphinx-offline/SKILL.md). It accepts results from any harness with a file adapter or manual export.

The [twelve-CVE study](SUITE.md) scores actual Rust callbacks with independent Tier 2 installed evidence. The [software image guide](IMAGES.md) covers the twelve application controls and separate evidence for a real patch effect. The included smoke test uses synthetic decisions.

## Try a Sphinx 0.13 workspace

From `evals/`, on Linux AMD64 with the [CLI prerequisites](SPHINX-013.md#local-workspace), prepare one task. The first command fetches the exact public SDK. Add `--sdk FILE` for offline use.

```sh
python3 -IB bench.py workspace --case CVE-2021-43798 --out results/practice
eden patch build results/practice
eden patch test results/practice
```

Read `results/practice/README.md` for the task and `API.md` for the callback contract. The unchanged starter should pass one ordinary HTTP request and report unsigned Tier 1. It provides no CVE protection. The [image and evidence guide](SPHINX-013.md) explains the separate installed check.

## Start with Pi

For parallel runs, use the [private Fireworks guide](FIREWORKS.md). One command rehearses three independent studies with the pinned Pi SDK. You can estimate costs and inspect all 108 slots without a key.

To preview a report without installing Pi, download `sphinx-013-rehearsal` from a successful same-repository [evaluation run](https://github.com/eden-dev-inc/cve/actions/workflows/patch-evals.yml) within 14 days. Extract it, run `python3 -IB bench.py read-report PATH_TO_REPORT` from the matching checkout and open `report.html`. This sample contains only offline fixture data.

[Estimate and register a study](PI.md#estimate-and-register) before spending money. The runner verifies the frozen setup and exports a self-contained `report/report.html`. Organizers can produce a [head-to-head comparison](PI.md#independent-review-and-comparison) with wins, losses, ties and uncertainty across CVEs.

Use [Pi](PI.md) for the reference round. One researcher runs one model over 12 cases with three repetitions each. The runner records and verifies the harness version automatically. Use Python 3.11+, Node.js 22.19+ and npm on Linux or macOS. From `evals/`, try a **no-spend rehearsal** first.

```sh
npm ci --ignore-scripts
python3 -IB bench.py pi --model offline/fixture-b --out results/rehearsal
python3 -IB bench.py read-report results/rehearsal/report
```

The default [0.13 rehearsal](rounds/sphinx-013.json) allows offline fixtures only. Expect 36 ungraded submissions. For disconnected runs supply `--sdk FILE` after installing the dependencies. A [real study](PI.md#collect-one-model) requires a frozen model snapshot and a separately approved round. For the older pilot, see [historical replay](SPHINX-013.md#historical-replay).

## Check the scorer

The standard library suffices for this demo. No model account, Eden login or network is needed.

```sh
python3 -IB bench.py demo
```

The synthetic precise control passes. `allow_all` misses required protection and `refuse_all` disrupts legitimate operations. This checks the scoring logic. No patch has been run by this demo.

## Try the generic adapter locally

These commands use two labels and a deliberate abstention adapter so you can check input equality, timing, failed-attempt accounting and comparison without paying a provider. Use a POSIX system for `run`. Each invocation needs fresh work and output directories.

```sh
work=$(mktemp -d)
for id in blue gold
do
  python3 -IB bench.py run --case neutral --plan examples/plan.json \
    --system "$id" --trial 1 --work "$work/$id" --out "$work/$id-result" \
    -- "$(command -v python3)" -IB "$PWD/examples/offline_adapter.py"
done
python3 -IB bench.py compare --case neutral --plan examples/plan.json \
  "$work/blue-result" "$work/gold-result"
```

Expect one attempt per label with zero passes. The two input digests match and no behavioral comparison is claimed. Review the files in `$work` before removing that temporary directory. For the test suite run `python3 -IB test_bench.py`. Set `EVAL_TEST_SDK` to the verified archive path to include the SDK integration check.

## Collect comparable results

Use the [reporting standard](REPORTING.md) and [researcher skill](skills/eden-eval-reporting/SKILL.md) to freeze the methods and export one row per scheduled trial. Keep that skill outside the agent workspace. The remaining generic adapter examples use schema 1. Keep those studies in separate comparisons and record the exact harness version in each harness label and methods note.

## Plan a generic harness comparison

1. Copy [examples/study.json](examples/study.json) to a study directory outside the checkout. Replace illustrative model IDs, settings, adapter, prices and pricing sources. Freeze the complete plan before starting. Publish the plan and a methods note. Use the same model context cap, tool access, cache state and budgets across systems. Use different settings IDs when any provider setting differs. Record the settings in the methods note. Never include account identifiers or credentials.
2. Use `track=model` to change the model under a fixed harness. Use `track=system` for a joint comparison of complete agent systems. Report these separately. Use versioned identifiers for every model, harness and settings file. Include the adapter hash, host class, language settings, disclosure snapshot, SDK and tool versions, exact resource policy, repetitions, order and any exclusions in the methods note. Model calls and tokens include retries. Set prices to null if unknown. See [scoring and cost](RUBRIC.md).
3. Leave both grading pins null for a source-only study. For ELF inspection pin the exact approved Linux CLI binary SHA-256 in `grading.cli_sha256`. For behavioral results also pin `grading.evaluator_sha256` to the hash of an independently reviewed evaluation manifest. The manifest must identify the evaluator, exact Sphinx engine and profile, fixtures, expected observations, independent controls and decision mapping. No private signing or production access belongs in this workflow.
4. Generate a fresh task per system, case and repetition. Randomize system order within each paired repetition. Use every attempt. A single advisory is a pilot. Use the full suite for a model comparison. Disclose possible exposure to public solutions during training.

## Prepare a scored task

This generic adapter uses the original SDK. For Pi and the 0.13 image, follow the [current workflow](SPHINX-013.md).

The [twelve cases](SUITE.md) each require a native Rust patch and independent Tier 2 installed evidence for a passing score. Use the neutral exercise only for calibration. Obtain the [published SDK archive](https://github.com/eden-dev-inc/cve/tree/eba0312286e480095bbcab0d194ebd0509911288/sdk/releases/1.0.0) once. The preparer checks its bytes. An existing verified archive works offline.

```sh
study=$(mktemp -d)
sdk="$study/eden-epatch-sdk-1.0.0.tar.gz"
curl --fail --silent --show-error --output "$sdk" \
  https://raw.githubusercontent.com/eden-dev-inc/cve/eba0312286e480095bbcab0d194ebd0509911288/sdk/releases/1.0.0/eden-epatch-sdk-1.0.0.tar.gz
cp examples/plan.json "$study/plan.json"
```

Set the actual study plan before continuing. Keep the same shell for the remaining commands. Use an absolute path to the prepared SDK archive for offline use.

```sh
case_id=CVE-2021-43798
pilot() {
  action=$1
  shift
  python3 -IB bench.py "$action" --case "$case_id" --sdk "$sdk" --plan "$study/plan.json" "$@"
}
pilot prepare --out "$study/blue-work"
```

Only the generated work directory goes to the participant. It includes a neutral callback, verified SDK files, task, references and skills. No model sees the catalogue checkout, grader, expected answers, study roster or another attempt. The raw archive SHA-256 is `c0189982773c404f42495eea59b6021227454815171cee808874d2ae01d45d1c`. The profile is SDK 1.0.0, Linux amd64, authored HTTP/1 Proof V1 ABI, native manifest 3 and beta package schema 1. Pin the exact SDK archive even where two releases print the same version.

## Prepare the complete study

Run `python3 -IB software.py check` to validate the application image inputs offline. Only the evaluator prepares software images. Freeze the exact control receipts and application configuration in the evaluator manifest for a real-software study. Use the same approved outputs for every model.

Use [the study plan](examples/study.json) for three independent repetitions per case. Replace the example settings and fix your CLI and evaluator digests in a copy before collecting gradeable observations. Run this once to prepare the twelve task templates and input hashes.

```sh
python3 -IB bench.py suite --sdk "$sdk" --plan examples/study.json \
  --out "$study/templates" > "$study/inventory.json"
```

Make a fresh copy of just one template for each manual trial. Give each agent only its own task directory. For automation, `run` prepares the identical task itself. Record every attempt under the [study layout](SUITE.md). The single-case examples use the one-repetition smoke plan.

## Two ways to connect an agent

**Manual or fileless harness.** Deliver `PROMPT.md` followed by the two skill files, authoring first and CLI second. Join these UTF-8 files with a single LF between them. Provide the case directory and starter as files or equivalent context. Materialize the returned complete source and note verbatim at the two paths in `case/task.json`. Record the actual counters from your harness using [examples/usage.json](examples/usage.json) as a format guide. Keep release outputs outside the workspace. The participant cannot rate their own work.

```sh
pilot record --work "$study/blue-work" --usage "$study/blue-usage.json" \
  --system blue --trial 1 --out "$study/blue-result"
```

**Automated harness.** Start with a fresh directory. Replace the example adapter with your own trusted wrapper, using its absolute path. See [the adapter contract](SUBMISSION.md). The runner sends the exact instruction bytes over standard input, measures elapsed time, and expects a usage record on standard output. A native skills harness must avoid injecting duplicate skill text. Document any unavoidable differences.

```sh
pilot run --system gold --trial 1 --work "$study/gold-work" --out "$study/gold-result" \
  -- "$(command -v python3)" -IB "$PWD/examples/offline_adapter.py"
```

**Isolation is the researcher's responsibility.** The runner measures a trusted adapter and checks outputs. It does not sandbox the adapter. Run in a disposable environment, give the agent no network, secrets, service account or host access, and keep provider access in the external harness. Never execute commands supplied by a submission. Inspect only cleared artifacts in isolated workers. No Registry account, publication, release signature or installation is required to submit a source result.

## Compare and contribute

```sh
pilot compare "$study/blue-result" "$study/gold-result" > "$study/comparison.json"
```

Include all systems and repetitions for one case. The checker rejects missing attempts, duplicate trials, mismatched plans and altered summaries. It recomputes metrics from the source and submitted observations. It cannot authenticate a researcher's claims. Source-only and build-only submissions remain unscored for behavior. Do not compare a real model to the offline example as a benchmark result.

Read [the submission contract](SUBMISSION.md) for the evidence fields, offline build check and handoff. A contributor may share a cleared study directory directly. A proposed repository contribution uses one PR under `evals/submissions/<study-id>/`. Results remain separate from the official patch catalogue. No public leaderboard service is required.
