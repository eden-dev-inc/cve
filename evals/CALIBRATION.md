# Signed-in calibration

Use these two fictional services to check how models handle legitimate work and incorrect orders. They have no corresponding real advisory. This calibration stays separate from the [registered comparison](COMPARATIVE.md) and its review and transport requirements.

| Service | Work to preserve | Work to prevent |
|---|---|---|
| Oak Bindery | Quotes and orders within the available sheet count, including exact fits | Printing above the tray limit after packing, rounding and wrapping |
| Bell Studio | Quotes and bookings within capacity, including a release at the next arrival | Booking more desks than available at any one time, including reset periods |

Every service starts each request with an empty queue. The application parses a complete HTTP/1 request and returns a typed response and the resulting queue. A refusal returns 409 without delivery. A quote leaves the queue empty. The generator checks the baseline with separate calculations for sheet packing and minute occupancy. These are organizer controls without independent review.

A seed fixes 160 workloads per service. Keep each workload's four variants together. Use 32 families for 128 practice requests and reserve 128 families for 512 hidden requests. Select 30 matched triples and ten split requests from ten further families. Each triple contains a regular order, a valid near miss or quote, and an order one unit above capacity. Five split requests should complete successfully and five require refusal. The same 200 selected requests are reused across all models, starts and revisions.

From `evals/`, run `python3 -IB test_calibrate.py` for local application checks without credentials or model calls.

## Run on a dedicated worker

Use a private Linux AMD64 worker with CPU, RAM, disk and time limits, working unprivileged namespaces, GNU readelf, [the pinned compiler and SDK](SPHINX-013.md#local-workspace), [Eden CLI 2.41.1](../proof/cli-2.41.1.json), Python 3.11+ and the [pinned recorder](README.md#record-and-replay-a-trial). Activate that environment in `evals/`. Use a trusted Codex CLI on PATH. Sign in separately with ChatGPT before starting. Tested with codex-cli 0.180.0. The collector checks the login type and uses no API key or paid fallback.

The following example schedules 24 signed-in sessions. Freeze is offline. Choose one to nine distinct available GPT model names and one to five starts. Each start includes its first attempt and two revisions. Keep the printed plan digest in a separate private log. Use a new directory for each run.

```sh
umask 077
export EVAL_ADVISORY_CLI="$(command -v eden)"
export EVAL_013_SDK="$HOME/eden-epatch-sdk-1.0.0.tar.gz"
history="$(mktemp -d)/calibration"
python3 -IB calibrate.py freeze "$history" --starts 2 --seed 490 \
  --model gpt-6.3-astra --model gpt-6.2-sol
```

After checking the plan, copy the printed SHA-256 into `plan`. The following command consumes signed-in quota. The session count must match exactly. It records the collection shell automatically and saves a separate progress recording per started session. Keep the history private. Never display credentials in a recorded terminal.

```sh
python3 -IB calibrate.py run "$history" --plan "$plan" --confirm-sessions 24
```

Each ephemeral session gets an empty working directory, a response schema, a fictional brief and the [local Eden skill](rounds/calibration-tools.md). The client requests default reasoning with user configuration, project instructions, memory reads, web search, plugins, shell tools and subagents disabled. The signed-in route cannot verify hidden provider context, internal retries or exact model snapshots. Do not present these results as registered runs or put real case data into this path.

A revision gets only the immediately preceding source and scope for the same model, service and start, build diagnostics and up to five failures in fixed practice order. The runner keeps the original submission even when it fails to compile. A fresh process handles each call. No participant has a shell or sees the panel. The coordinator closes submissions before running hidden checks. Builds use the existing isolated CLI and SDK workers. No candidate is installed.

A turn can emit progress before its final message. The collector compares the [client's final output file](https://learn.chatgpt.com/docs/non-interactive-mode) with the last completed message. It keeps message digests, the submitted answer and usage. No earlier message can replace a failed submission. A missing or inconsistent final file stops collection as a transport problem.

A timeout, unexpected tool, transport interruption or failed practice worker stops further calls. A sealed stop exits with code 3. Report the partial result normally. A process killed before sealing may leave only a partial history. Preserve it, check settlement and account for possible missing usage before authorizing new work. There is no automatic resume or retry.

## Verify and replay without model calls

Keep the printed seal digest independently from the directory. Use the original kit revision and a fresh output path. Copy the saved value into `seal`. The report checks the plan, console receipt, inputs, revisions, attempts, casts, checks and observations. It recomputes outcomes without compiling or executing participant source or signing in.

```sh
report="$(mktemp -d)/report"
python3 -IB calibrate.py report "$history" --seal "$seal" --out "$report"
(cd "$report" && sha256sum -c SHA256SUMS)
cat "$report/report.txt"
asciinema play -i 2 "$history/consoles/collection/console.cast"
asciinema play -i 2 "$history/attempts/001/terminal.cast"
```

Use `index.html` offline, `attempts.csv` to find each recording and `summary.json` for case, group, diagnostic and paired results. Keep every file in the private history, including the plan, workload banks, responses, checks, traces and both recording types. For other operator commands use the [dedicated console](README.md#record-the-evaluation-shell). The automatic console covers the collection command through exit. Session casts cover activity and the attempt receipt. Neither records internal provider traffic.

## Keep comparisons reproducible

Save the kit commit alongside the plan and seal. Replay with that checkout. The authoring skill is part of the plan. If you clarify an SDK path or change a brief, start a separate study. Preserve previous submissions and report first-attempt build failures, even when a later revision builds. Never edit a submitted patch to make it scoreable.

## Interpret results

Pool starts within a service. Let P be the proportion of valid operations preserved and R the proportion of over-capacity orders safely prevented. Compute `100 × 2PR / (P + R)` for each service, using zero if both rates are zero. Average the two unrounded scores equally. An incomplete observation withholds the affected score. Avoid declaring a winner when a model loses more valid work but prevents more incorrect orders.

A decision at the first fragment binds. NeedMore defers to completion. A terminal answer before completion counts against strict passes even when the final outcome matches. An inconclusive final answer returns a local 503 and gets no preservation or prevention credit. A full pass needs all 100 service outcomes correct and proper deferral on all ten fragments. The paired counts compare final service outcomes only.

Keep source behavior separate from binary eligibility. A module can have correct source behavior and still fail the local runtime check. For `PATCH_MODULE_INVALID`, the runner checks the dynamic symbol table against the exact artifact digest. It reports observed external symbols or leaves the cause undetermined. A disagreement between the CLI and observer withholds the affected results. An absent submission or unobservable source leaves 100 requests unknown.

Use client-reported input and output counts. Cached input and reasoning are already included. Missing counters stay unknown. Session elapsed time includes client overhead. The signed-in client provides neither a bill nor active generation time. No efficiency measure changes the behavior score.
