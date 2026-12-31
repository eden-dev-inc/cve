# Sphinx patch generation evaluations

[Select an application panel](APPLICATION_SELECTION.md) from privately reviewed CVE evidence. Reproduce the order, see coverage gaps and replace a case without changing other positions.

[Reproduce the December 31 Fireworks comparison](research/2026-12-31/README.md).
Check 796 scored turns across ten models and 34 HTTP cases, compare each
round with Forge Cyber 1 and account for the 181 calls outside the scores.

[Audit the OpenCode method for 34 HTTP cases](OPENCODE.md). Use invented
data for ten anonymous model slots to check three rounds of scores and
resource use offline with Python’s standard library.

[Compare nine models across 34 HTTP cases](research/2026-12-30/README.md). The December 30 study covers 703 turns. Reproduce the scores, estimated cost, tokens and time with Python’s standard library. The inventory lists OpenSSH separately.

[Reproduce the December 29 study](research/2026-12-29/README.md) of nine models across 20 cases. The public verifier checks all three attempts from anonymized counts using only Python’s standard library.

Can an agent produce a precise defensive patch for a known CVE while preserving ordinary operations? This research pilot uses an isolated `cve/<id>/http-request-filter/src/lib.rs` task layout, a [single prompt](PROMPT.md), an [authoring skill](skills/eden-patch-author/SKILL.md) and an [Eden CLI and Sphinx skill](skills/eden-cli-sphinx-offline/SKILL.md). It accepts results from any harness with a file adapter or manual export.

The [twelve-CVE study](SUITE.md) scores actual Rust callbacks with independent Tier 2 installed evidence. The [software image guide](IMAGES.md) covers the twelve application controls and separate evidence for a real patch effect. The included smoke test uses synthetic decisions.

For [advisory-only generation](COMPARATIVE.md#advisory-only-generation), compare first submissions on 50 independently reviewed cases with 100 fixed hidden requests each. Agents receive advisory facts and Eden tool skills. They author the source and their own tests. Inspect revisions separately. Open the private [benchmark charts](COMPARATIVE.md#read-the-benchmark-charts) to compare behavior, price, speed, build evidence and token use.

For local application controls, [run the offline sample services](SAMPLE_SERVICES.md). Verify preservation on ordinary JSON and multipart operations and see which advisories still lack observations.

For [service outcome grading](SERVICE_OUTCOMES.md), import reviewed offline baseline and candidate observations. Compare preservation and remediation separately for each submission. This profile leaves the decision-based histories on their original kit.

For a [signed-in calibration](CALIBRATION.md), run fresh ChatGPT sessions against two fictional business services. Compare first attempts and revisions privately, outside the registered advisory study.

## Evaluate an existing patch

After [one-time setup](EVALUATE.md#one-time-operator-setup), run a saved submission from this directory. Use a new private output directory for each trial.

```sh
python3 -IB evaluate.py --list
python3 -IB evaluate.py --case bindery --patch ./lib.rs --out ./trial
```

[Choose a case and verify the result](EVALUATE.md). The CVE examples measure valid traffic only. The two public fictional services exercise full behavior scoring. For an isolated application with both valid and unwanted operations, [freeze the private notebook](EVALUATE.md#freeze-the-private-notebook) once before collecting submissions.

## Try a Sphinx 0.13 workspace

From `evals/`, on Linux AMD64 with the [CLI prerequisites](SPHINX-013.md#local-workspace), prepare one task. The first command fetches the [verified protocol SDK](../docs/sdk-catalogue.md#verify-the-sdk) for the [current CLI](../projects/README.md#check-your-tools). Use the patch version from the starter. Add `--sdk FILE` for offline use.

```sh
python3 -IB bench.py workspace --case CVE-2021-43798 --out results/practice
eden patch build results/practice
eden patch test results/practice
```

Read `results/practice/README.md` for the task and `API.md` for the callback contract. The unchanged starter should pass one ordinary HTTP request with `qualification=unsigned`, `tier=null` and `runtime.status=isolated_compatible`. It provides no CVE protection. The [image and evidence guide](SPHINX-013.md) explains the separate installed check.

## Record and replay a trial

Every new trial requires a private [asciinema](https://docs.asciinema.org/manual/cli/quick-start/) recording. From `evals/`, install the pinned Python writer and player once and activate the environment for each session.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install --require-hashes -r requirements.txt
```

The runner records its own terminal output as it happens. Each cast identifies the study by a short plan digest, the case and the repetition. Pi displays model calls, responses, retries and tool calls. Generic adapters and manual trials supply counts at the end. The final lines show the outcome and a receipt for the trial.

These automatic recordings show runner progress only. They omit shell commands, user input, messages, reasoning, environment, private paths and provider details. Use the [dedicated console](#record-the-evaluation-shell) for command playback. No account or upload is needed. The [recording skill](skills/eden-eval-recordings/SKILL.md) guides researchers through collection, retention and playback.

Pi and Fireworks check the writer before consuming a registration. Generation stops if the recorder cannot start. Keep partial files after interruption. Start any authorized repeat in a fresh directory. The verifier checks the SHA-256, trial identity, output, event order and completion. Playback must cover the measured trial duration, allowing for timestamp rounding. Verify received studies before playing their files. A checksum cannot authenticate the researcher's machine.

## Record the evaluation shell

Start the [dedicated console](console.py) from an interactive Linux terminal with Bash, Python 3.11+ and the pinned recorder above. Use a trusted offline workspace and the registered study or plan SHA-256. Set `history` to the private history directory for this replication and `trial` to a unique public label that matches the run log. Include the case, model alias, start and revision for a single attempt. Use a batch label for a shell supervising multiple attempts. Start after the runner initializes any history that must be fresh.

```sh
trial=CVE-2021-43798-offline-1
python3 -IB console.py record --history "$history" --study "$pin" --trial "$trial"
```

At `eden$ `, run the commands under review. The shell uses the current working directory, the operator’s PATH, a temporary home and no startup files or persistent shell history. Prepare any offline tooling it needs on PATH first. Only this console is recorded. Other terminals, commands inside scripts and provider internals are outside its view unless they print to this terminal. Keep the console outside the model workspace. It grants no shell to a model.

The recording starts at the first prompt. It shows terminal echo, including visible edits and interactive answers, and combines standard output and error in display order. Bash prints the last exit status at each new prompt. Run commands separately to see a status for each. Timing, line breaks and terminal resizes are preserved. Finish with `exit`. The final status appears in playback and is returned to the caller. Save the printed receipt SHA-256 separately with the trusted run log.

**Keep sensitive work outside the session.** The recorder never writes stdin events. A prompt that disables terminal echo leaves a hidden-input marker. Anything printed or echoed visibly can be recorded, including pasted credentials, expanded commands and private paths. At an idle prompt, press **Ctrl-]** by itself and wait for the omission marker before a private step. Press it again once output has stopped and wait for the resume marker. A pause intentionally leaves a gap. Never print a secret to test masking. Use only trusted output and a disposable environment. Run untrusted code only in the approved isolated worker.

### Verify and replay a console

Keep the whole private history, including `consoles/<trial>/console.cast` and `receipt.json`, together. The receipt binds the study, trial, exit code and cast digest. After moving the directory, point `history` to the restored copy and use the original `pin`, `trial` and independent receipt digest. Play only trusted, verified recordings.

```sh
python3 -IB console.py verify --history "$history" --study "$pin" \
  --trial "$trial" --receipt "$receipt" &&
  asciinema play "$history/consoles/$trial/console.cast"
```

Verification reports the exit code and omission markers. A nonzero shell exit can have complete evidence. A disconnect, interrupted recorder or exit during a pause leaves partial evidence without a completion receipt. Keep the partial cast and use a new trial label for a repeat. Never replace or reconstruct a recording.

Use `python3 -IB console.py identify "$cast"` to distinguish a console from runner progress without displaying its contents. Identification alone cannot verify either. Continue to verify progress casts with the matching study kit. A console adds private evidence and leaves the runner’s checks and scores intact. Keep both out of Git, public reports, CI uploads and participant inputs.

## Start with Pi

For parallel runs, use the [private Fireworks guide](FIREWORKS.md). One command rehearses three independent studies with the pinned Pi SDK. You can estimate costs and inspect all 108 slots without a key.

To preview a report without installing Pi, download `sphinx-013-rehearsal` from a successful same-repository [evaluation run](https://github.com/eden-dev-inc/cve/actions/workflows/patch-evals.yml) within 14 days. Extract it, run `python3 -IB bench.py read-report PATH_TO_REPORT` from the matching checkout and open `report.html`. This sample contains only offline fixture data.

[Estimate and register a study](PI.md#estimate-and-register) before spending money. The runner verifies the frozen setup and exports a self-contained `report/report.html`. Organizers can produce a [head-to-head comparison](PI.md#independent-review-and-comparison) with wins, losses, ties and uncertainty across CVEs.

Use [Pi](PI.md) for the reference round. One researcher runs one model over 12 cases with three repetitions each. The runner records and verifies the harness version automatically. Use Python 3.11+, Node.js 22.19+ and npm on Linux or macOS. From `evals/`, try a **no-spend rehearsal** first.

```sh
npm ci --ignore-scripts
python3 -IB bench.py pi --model offline/fixture-b --out results/rehearsal
python3 -IB bench.py read-report results/rehearsal/report
asciinema play -i 2 results/rehearsal.casts/CVE-2021-43798-1.cast
```

The default [0.13 rehearsal](rounds/sphinx-013.json) allows offline fixtures only. Expect 36 ungraded submissions. For disconnected runs supply `--sdk FILE` after installing the dependencies. A [real study](PI.md#collect-one-model) requires a frozen model snapshot and a separately approved round. To reproduce a registered trial, use the [frozen study inputs](SPHINX-013.md#frozen-studies).

## Keep and restore a private history

**Keep the entire `.casts/` directory for as long as you retain the run.** Starting with kit 0.5.0, it holds the original recordings, plan, source, scope notes and attempt records. The runner saves each attempt before moving on. Public reports contain no recordings. Keep histories outside Git, CI uploads and model workspaces. Share them only with authorized reviewers.

For the Pi rehearsal above, save a copy to a fresh location in your private archive. Verify the copy with the same kit, round and SDK before retiring any scratch data. These commands also work after moving the archive to a different host with the same inputs.

```sh
umask 077
archive="$HOME/private-evals"
mkdir -p "$archive"
saved="$archive/rehearsal.casts"
test ! -e "$saved" && cp -R results/rehearsal.casts "$saved" &&
  python3 -IB bench.py pi-report --history "$saved" --out "$archive/reproduced" &&
  diff -r "$saved/study/report" "$archive/reproduced" &&
  asciinema play -i 2 "$saved/CVE-2021-43798-1.cast"
```

For other Pi rounds add `--round FILE --sdk FILE`. Each `study/attempts/<case>/<trial>/attempt.json` pins the matching cast through `cast_sha256`. A completed run includes the checksummed report under `study/report/`. An interruption can leave a partial cast and no finished attempt. Preserve it with the earlier records. A slot skipped before dispatch has no cast. Never treat partial output as a completed trial.

- **Fireworks** saves one history per model. Retain the [private run directory and billing evidence](FIREWORKS.md#inspect-retain-and-reproduce) as well. Each `study-N.casts/` works with `pi-report --history`.
- **Generic and manual trials** use `--recordings DIR` or the default `<out>.casts` for `run`. Keep one private directory per plan and replication. Each `<case>-<system>-<trial>.cast` goes with `attempts/<case>/<system>/<trial>/`. Later `record` imports preserve the original and save each measured version under `records/<case>/<system>/<trial>/<attempt_sha256>/`. Use the digest printed by `record` to select it.
- **Earlier studies** still need their original kit and files. For [0.4.0](https://github.com/eden-dev-inc/cve/tree/ad57c6d1e93a94656f5548354ceb0ce827031491/evals), retain the study and sibling recordings together. A report or checksum cannot restore a missing recording.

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
history="$work/pilot.casts"
for id in blue gold
do
  python3 -IB bench.py run --case neutral --plan examples/plan.json \
    --system "$id" --trial 1 --recordings "$history" --work "$work/$id" --out "$work/$id-result" \
    -- "$(command -v python3)" -IB "$PWD/examples/offline_adapter.py"
done
python3 -IB bench.py compare --case neutral --plan "$history/plan.json" --recordings "$history" \
  "$history/attempts/neutral/blue/1" "$history/attempts/neutral/gold/1"
```

Expect one attempt per label with zero passes. The two input digests match and no behavioral comparison is claimed. Copy the entire `pilot.casts/` directory to private storage and set `history` to the new path. Repeat `compare` before playing `asciinema play "$history/neutral-blue-1.cast"`. For the test suite run `python3 -IB test_bench.py`. Set `EVAL_TEST_SDK` to the verified archive path to include the SDK integration check.

## Collect comparable results

Use the [reporting standard](REPORTING.md) and [researcher skill](skills/eden-eval-reporting/SKILL.md) to freeze the methods and export one row per scheduled trial. Keep that skill outside the agent workspace. The remaining generic adapter examples use schema 1. Keep those studies in separate comparisons and record the exact harness version in each harness label and methods note.

## Plan a generic harness comparison

1. Copy [examples/study.json](examples/study.json) to a study directory outside the checkout. Replace illustrative model IDs, settings, adapter, prices and pricing sources. Freeze the complete plan before starting. Publish the plan and a methods note. Use the same model context cap, tool access, cache state and budgets across systems. Use different settings IDs when any provider setting differs. Record the settings in the methods note. Never include account identifiers or credentials.
2. Use `track=model` to change the model under a fixed harness. Use `track=system` for a joint comparison of complete agent systems. Report these separately. Use versioned identifiers for every model, harness and settings file. Include the adapter hash, host class, language settings, disclosure snapshot, SDK and tool versions, exact resource policy, repetitions, order and any exclusions in the methods note. Model calls and tokens include retries. Set prices to null if unknown. See [scoring and cost](RUBRIC.md).
3. Leave both grading pins null for a source-only study. For ELF inspection pin the exact approved Linux CLI binary SHA-256 in `grading.cli_sha256`. For behavioral results also pin `grading.evaluator_sha256` to the hash of an independently reviewed evaluation manifest. The manifest must identify the evaluator, exact Sphinx engine and profile, fixtures, expected observations, independent controls and decision mapping. No private signing or production access belongs in this workflow.
4. Generate a fresh task per system, case and repetition. Randomize system order within each paired repetition. Use every attempt. A single advisory is a pilot. Use the full suite for a model comparison. Disclose possible exposure to public solutions during training.

## Prepare a scored task

For Sphinx 0.13 use [the protocol SDK and current workspace](SPHINX-013.md).
The generic schema 1 examples below use a separate portable pilot format.
Keep those inputs outside the CLI project and compare only identical round digests.

The [twelve cases](SUITE.md) each require a native Rust patch and independent Tier 2 installed evidence for a passing score. Use the neutral exercise only for calibration. Set `PILOT_SDK` to the exact archive named by your independent pilot registration.
The preparer checks its expected archive and manifest. A signed report or a
frozen round must be reproduced with its recorded kit revision.

```sh
study=$(mktemp -d)
sdk="$PILOT_SDK"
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

Only the generated work directory goes to the participant. It includes a neutral callback, verified SDK files, task, references and skills. No model sees the catalogue checkout, grader, expected answers, study roster or another attempt. Use the portable pilot’s registered SDK and manifest hashes to reproduce its Linux amd64 HTTP/1 inputs. A version string alone cannot identify that archive.

## Prepare the complete study

Run `python3 -IB software.py check` to validate the application image inputs offline. Only the evaluator prepares software images. Freeze the exact control receipts and application configuration in the evaluator manifest for a real-software study. Use the same approved outputs for every model.

Use [the study plan](examples/study.json) for three independent repetitions per case. Replace the example settings and fix your CLI and evaluator digests in a copy before collecting gradeable observations. Run this once to prepare the twelve task templates and input hashes.

```sh
python3 -IB bench.py suite --sdk "$sdk" --plan examples/study.json \
  --out "$study/templates" > "$study/inventory.json"
```

Make a fresh copy of just one template for each manual trial. Give each agent only its own task directory. For automation, `run` prepares the identical task itself. Record every attempt under the [study layout](SUITE.md). The single-case examples use the one-repetition smoke plan.

## Two ways to connect an agent

**Manual or fileless harness.** Start the following `manual` command before handing over the prompt. Leave it open during the trial. Deliver `PROMPT.md` followed by the two skill files, authoring first and CLI second. Join these UTF-8 files with a single LF between them. Provide the case directory and starter as files or equivalent context. Materialize the returned complete source and note verbatim at the two paths in `case/task.json`. Record the actual counters from your harness using [examples/usage.json](examples/usage.json) as a format guide. Keep release outputs outside the workspace. The participant cannot rate their own work.

```sh
pilot manual --work "$study/blue-work" --usage "$study/blue-usage.json" \
  --system blue --trial 1 --recordings "$study/private.casts"
```

After saving the files and counters, press Enter. Set `BLUE_CAST` to the printed `cast_sha256`. Import the same trial with its original recording.

```sh
pilot record --work "$study/blue-work" --usage "$study/blue-usage.json" \
  --system blue --trial 1 --out "$study/blue-result" \
  --recordings "$study/private.casts" --cast-sha256 "$BLUE_CAST"
```

**Automated harness.** Start with a fresh directory. Replace the example adapter with your own trusted wrapper, using its absolute path. See [the adapter contract](SUBMISSION.md). The runner sends the exact instruction bytes over standard input, measures elapsed time, and expects a usage record on standard output. A native skills harness must avoid injecting duplicate skill text. Document any unavoidable differences.

```sh
pilot run --system gold --trial 1 --recordings "$study/private.casts" --work "$study/gold-work" --out "$study/gold-result" \
  -- "$(command -v python3)" -IB "$PWD/examples/offline_adapter.py"
```

**Isolation is the researcher's responsibility.** The runner measures a trusted adapter and checks outputs. It does not sandbox the adapter. Run in a disposable environment, give the agent no network, secrets, service account or host access, and keep provider access in the external harness. Never execute commands supplied by a submission. Inspect only cleared artifacts in isolated workers. No Registry account, publication, release signature or installation is required to submit a source result.

## Compare and contribute

```sh
pilot compare --recordings "$study/private.casts" "$study/blue-result" "$study/gold-result" > "$study/comparison.json"
```

Include all systems and repetitions for one case. The checker rejects missing attempts, duplicate trials, mismatched plans and altered summaries. It recomputes metrics from the source and submitted observations. It cannot authenticate a researcher's claims. Source-only and build-only submissions remain unscored for behavior. Do not compare a real model to the offline example as a benchmark result.

Read [the submission contract](SUBMISSION.md) for the evidence fields, offline build check and handoff. A contributor may share a cleared study directory directly. A proposed repository contribution uses one PR under `evals/submissions/<study-id>/`. Results remain separate from the official patch catalogue. No public leaderboard service is required.
