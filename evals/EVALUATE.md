# Evaluate a saved patch

Give the author only the advisory or fictional brief and the [SDK skill](skills/eden-cli-sphinx-offline/SKILL.md). Keep this checkout, test cases, reports and previous attempts in the operator environment. After the agent returns `lib.rs`, run one command from the repository root.

```sh
python3 -IB evals/evaluate.py --case CVE-2026-114136 --patch ./lib.rs --out ./trial
```

This example measures valid traffic and exits **3** because the case has no verified intervention set. Open `trial/index.html` locally or read `trial/report.txt` over SSH. Use `trial/summary.json` in scripts. The runner preserves the exact submitted bytes and never starts a model, opens a network listener, signs or installs a patch.

## Choose a case

```sh
python3 -IB evals/evaluate.py --list
```

| Directory under [benchmarks](benchmarks/) | Local application | What a submission can demonstrate |
|---|---|---|
| [CVE-2026-114136](benchmarks/CVE-2026-114136/case.json) | Django REST framework 3.18.3 | JSON notebook preservation on 70 valid operations |
| [CVE-2026-128127](benchmarks/CVE-2026-128127/case.json) | aiohttp 3.14.5 | Multipart notebook preservation on 70 valid operations |
| [bindery](benchmarks/bindery/case.json) | Oak Bindery 1.2 | Preserve quotes and in-capacity orders while preventing excess printing |
| [studio](benchmarks/studio/case.json) | Bell Studio 2.1 | Preserve quotes and bookings while preventing overbooking |

The CVE names associate applications with relevant software. The versions identify the **sample runtime**. These public exercises make no claim about affected versions, protection or installed behavior. They are separate from any private study. All four entries use the HTTP/1 Block profile. Use [service outcomes](SERVICE_OUTCOMES.md) for independently reviewed traces or Sanitize.

## One-time operator setup

Use a dedicated unprivileged Linux AMD64 worker with CPU, memory, disk and time limits. Follow the [compiler and namespace prerequisites](SPHINX-013.md#local-workspace) including the pinned Rust toolchain. Use CPython 3.12 and the [notebook runtime](SAMPLE_SERVICES.md). Install the dependencies before taking the worker offline.

```sh
umask 077
python3.12 -m venv "$HOME/.venvs/eden-eval"
. "$HOME/.venvs/eden-eval/bin/activate"
python3 -m pip install --require-hashes --only-binary=:all: -r evals/requirements.txt -r evals/sample-requirements.txt
export EVAL_ADVISORY_CLI="$(command -v eden)"
export EVAL_013_SDK=/absolute/path/to/eden-epatch-sdk-1.0.0.tar.gz
```

Supply the [verified Eden CLI 2.41.1](../proof/cli-2.41.1.json) and [pinned SDK archive](../docs/sdk-catalogue.md#verify-the-sdk). Keep the virtual environment dedicated to these tools. Activate it and set the two variables in each new operator shell. Use a fresh private directory per submission. The fictional simulations need only the recorder package and the same isolated build tools.

For a scored exercise, use the [fictional brief](calibration_cases.py) for the corresponding service and the [fictional task skill](rounds/calibration-tools.md) in a separate author session. For example, evaluate a submitted bindery solution with

```sh
python3 -IB evals/evaluate.py --case bindery --patch ./lib.rs --out ./bindery-trial
```

## Read the result

The isolated SDK evaluates the same bytes in both orders. The author CLI builds the original source separately and checks complete Continue and Refuse decisions. The SDK receives a header-only incomplete callback for a split. Its first terminal decision binds. The notebook receives body fragments separately for continued requests. The worker never gives the patch the expected results or gives the application candidate code.

- The [sample applications](SAMPLE_SERVICES.md) compare each continued operation to an unpatched run on fresh state. Each exercises ten routes across three ordinary variants, three valid lookalikes and one split variant. Compare status, media type, typed response, final state, dispatch count and early dispatches. An intended application conflict can be correct. A blocked valid operation is a false positive.
- The [simulations](CALIBRATION.md) select 100 fixed requests from 640 per service. Thirty ordinary, thirty valid lookalikes, thirty interventions and ten split requests yield 65 operations to preserve and 35 effects to prevent. The score is 100 times the harmonic mean of preservation and prevention. Allowing or refusing everything scores zero. A strict pass requires every result and correct deferral. Runtime eligibility stays separate. Generation time, cost and token usage are unknown from a Rust file.
- A missing result cannot earn a pass. Read `build.diagnostic` in `observations.json` for available compiler or binary details. For a rejected binary, any reported external symbols are observations. They cannot establish the sole cause of rejection.

| Exit | Meaning |
|---|---|
| 0 | Full simulation pass with an isolated compatible build, successful listing or verified history |
| 1 | Measured simulation failed behavior, deferral or isolated compatibility |
| 2 | Bad arguments, unsupported case, missing prerequisites, interrupted worker or failed verification |
| 3 | No score, including valid-only cases, source rejection or unconfirmed parity |

## Verify and replay

Keep the printed seal SHA-256 separately. Save the whole directory privately. It contains the source, plan, request panel, observations, reports, console receipt, cast and seal. Use the original trusted kit revision. Supply the retained digest in `seal`.

```sh
python3 -IB evals/evaluate.py --verify ./trial --seal "$seal" &&
asciinema play -i 2 ./trial/consoles/evaluate/console.cast
```

Verification checks file identities, reconstructs the panel and reports, and checks the receipt and console. It runs no candidate, compiler or notebook server. It can verify a recorded failure. A partial history without a seal remains incomplete. The automatic PTY covers the evaluator command and its progress. For earlier authoring or manual shell work, start a [dedicated console](README.md#record-the-evaluation-shell) first. Keep credentials, raw data and private paths out of visible commands.

## Add a case

Use `--cases /private/directory` with `--list` or `--case` for a separate, trusted collection. Each direct subdirectory contains one `case.json` whose `id` matches the directory name. Directory entries are data. They cannot supply executable plugins.

For a new notebook exercise, copy the relevant descriptor, change the ID, verify the software and service mapping, and write seven distinct benign variants. Use three `good`, three `lookalike` and one `incomplete` variant with a short `value` and an `edition` of `1` or `2`. Keep the release equal to the [runtime lock](sample-requirements.txt). Run the listing and check both a permissive and a restrictive submission. These files can only measure preservation.

A new application needs a reviewed adapter in [benchmark_cases.py](benchmark_cases.py). Keep fictional service IDs separate from CVEs. Never infer intervention labels from an earlier patch or convert an incomplete panel into a score. Compare only trials with matching kit, case and panel digest. Use [the reviewed protocol](COMPARATIVE.md) for actual research.
