# Synthetic patch benchmark

Compare independently authored HTTP/1 patches on three fictional applications.
All cases use the same isolated SDK path. The service contract determines the
answer. The grader never compares a submission to an Eden patch. Keep generated
requests, seeds, submissions, recordings and results private. These are application
simulations. They establish no real advisory coverage or installed qualification.

## Score one patch

Use a dedicated, unprivileged Linux AMD64 worker with resource limits and the
[local compiler, namespaces and SDK](SPHINX-013.md#local-workspace). Use CPython
3.12, GNU readelf and the [pinned recorder](README.md#record-and-replay-a-trial).
From `evals/` activate that environment. Set `EVAL_013_SDK` to the pinned
[SDK 1.0.0 archive](../docs/sdk-catalogue.md#verify-the-sdk) and
`EVAL_SYNTHETIC_CLI` to the extracted [Linux AMD64 CLI 2.42.3](https://eden.dev/eden/releases/2.42.3/linux-amd64/eden-cli.tar.gz).
The worker checks both digests before compilation. Other profiles still use their
original CLI. The synthetic profile needs edit support.

```sh
umask 077
python3 -IB evaluate.py --list
python3 -IB synthetic.py brief SYN-009
python3 -IB evaluate.py --case SYN-009 --patch /private/lib.rs --out /private/first
```

Pass only the JSON from `brief` to the author. Keep the source unchanged.
The last command evaluates 100 requests, records its shell and prints a seal.
Use a fresh output directory outside the repository. The single-patch command
picks a fresh seed. For matched offline controls, use `synthetic_grade.py evaluate`
with the same three options and the same explicit private `--seed` on each run.
Keep the printed seal independently. To verify and inspect request 17 of the
first attempt, use the following command with `seal` set to that value.

```sh
python3 -IB synthetic_grade.py verify /private/first --seal "$seal" --inspect 1 17
```

Verification rebuilds the sample, checks the source, callbacks, recorded command
and every report byte. It never runs the candidate or contacts a model. The
optional inspection prints private input, outcomes, proposed edits and service
effects. Only inspect on a private terminal.

## Case directory

| ID | Application | Task | Rules under test |
|---|---|---|---|
| SYN-001 | Mica | Mixed · pilot | Single-pass escapes, UTF-8, scalar and UTF-16 counts, locked captions |
| SYN-002 | Mica | Repair | Nested style, tabs, resets, combining marks, peak and final columns |
| SYN-003 | Mica | Block | Locale-dependent equality, owner aliases and overlapping pages |
| SYN-004 | Mica | Mixed | Section overrides, page parity and locked placement |
| SYN-005 | Mica | Repair | Stable ordering, forward references and reversed slices |
| SYN-006 | Sable | Block | Rotation, nested group limits, spacing and ink use |
| SYN-007 | Sable | Repair · pilot | Nested repeats, inactive panels and inter-copy spacing |
| SYN-008 | Sable | Mixed | Versioned transform order, nested saves and intermediate limits |
| SYN-009 | Sable | Repair | Expanded bytes, alignment, deduplication and offsets |
| SYN-010 | Sable | Block | Nested conditionals, mirrored faces and paint conflicts |
| SYN-011 | Pollen | Block · pilot | Atomic rebooking, resets, shared staffing and prefix limits |
| SYN-012 | Pollen | Mixed | Reallocation, strict queues, tie order and running snapshots |
| SYN-013 | Pollen | Repair | Half-even and half-up rounding, fractional allocation and tie direction |
| SYN-014 | Pollen | Block | Scoped palettes, temporary windows and ancestor budgets |
| SYN-015 | Pollen | Mixed | Simultaneous transfers, remainders and locked round balances |

The pilot has one case per application and mode. Report it separately.
The comparison uses the other twelve, four of each mode. Each case contributes
one fixed sample of 100 requests across all models, starts and revisions.
This gives 300 distinct scored inputs in the pilot and 1,200 in the comparison.
Repeating an input does not increase the number of independent cases.

## How the sample works

The generator predicts results before the service parses the serialized jobs.
Each prediction must agree with the service and every repair must be stable.
A private seed determines 200 families of three complete jobs plus 40 separate
ambiguous prefixes per case. Each triple contains a routine job, a legitimate
near miss and a job requiring intervention. The two possible completions of a
prefix have equal wire lengths and different required decisions.

Keep 40 triples and eight splits for practice (128). In the comparison, ten
practice triples and two splits combine rules. The pilot uses simpler practice
jobs. From the other 512 inputs, take one family per complete stratum and one
per split stratum. This gives 30 routine jobs, 30 lookalikes, 30 interventions
and ten split inputs. Five splits finish valid and five require intervention.
Family membership, request bodies and selected prefixes are disjoint across
practice and scoring. Keep the other 412 hidden inputs out of the score.

For SYN-011 the 30 complete scored families include ten without a preview,
ten with a small preview and ten with an oversized preview. Ten families use
different spellings of the same numeric ID. All three preview groups include
both consistent and mixed spellings. Compare runs only on the same frozen
bank and brief. Replay an earlier pilot with its original kit.

## Run a signed-in comparison

Use a trusted Codex CLI signed in with ChatGPT. The collector uses fresh,
ephemeral sessions in empty directories, the default reasoning setting and
no tool access. It checks the signed-in client identity. No paid API fallback
is configured. Freezing is offline. The following example schedules 54 sessions.

```sh
pilot="$(mktemp -d)/pilot"
python3 -IB synthetic.py freeze "$pilot" --panel pilot --starts 3 --workers 2 \
  --model gpt-6.3-astra --model gpt-6.2-sol
```

Keep the plan digest separately as `plan`. Confirm the exact total from freeze.
Only `run` spends signed-in quota. Omit `--through` to finish all remaining
rounds in one command. For a staged run, use a cumulative limit and retain
each printed checkpoint before continuing.

```sh
python3 -IB synthetic.py run "$pilot" --plan "$plan" --confirm-sessions 54 --through 18
# Set checkpoint to the printed SHA-256 before continuing.
python3 -IB synthetic.py run "$pilot" --plan "$plan" --confirm-sessions 54 --checkpoint "$checkpoint"
# Use the new checkpoint from the second command.
python3 -IB synthetic_grade.py score "$pilot" --plan "$plan" --checkpoint "$checkpoint"
```

For nine models, three pilot starts give 243 sessions. After checking the pilot,
freeze a new folder with `--panel comparison --starts 5` and the same roster.
That gives 1,620 sessions. Use one to nine distinct model names, one to five
starts and one to four concurrent clients. A new plan represents a new study.

Complete each round before any revision. Each revision receives only the same
model's previous submission from that start, its build diagnostics and up to
five failing practice examples with expected and observed outcomes. If a source
failed to compile there are no measured practice examples. A compiler error
uses its scheduled slot. A client or worker interruption stops new dispatches
and lets already started sessions settle. A sealed exit 3 preserves those
attempts and allows continuation at the next unused slot after investigation.
Preserve an unsealed history for diagnosis. Never retry a spent slot.

Scoring closes collection before the first hidden check. It normally requires
all sessions. `--close-partial` deliberately closes a shorter sealed study and
retains all unstarted rows. Keep the resulting gaps visible. Do not resume a
closed history.

## Read and verify the results

Retain the score seal as `seal`, separate from the complete private directory.
Use the original frozen kit for replay. An optional `--out` writes a new
verified copy of the report.

```sh
python3 -IB synthetic_grade.py verify "$pilot" --seal "$seal"
less -S "$pilot/report/REPORT.txt"
asciinema play -i 2 "$pilot/consoles/run-0001/console.cast"
asciinema play -i 2 "$pilot/attempts/0001/terminal.cast"
```

[Command recordings](skills/eden-eval-recordings/SKILL.md) cover freeze,
collection batches and scoring or the saved-source evaluation. Session casts
show model activity and receipt IDs. Operator commands outside these entry
points need a separate console. Keep client login and raw provider logs outside
all recordings.

Open `report/index.html` locally. Compare rounds, metrics, case heat maps,
build reasons and paired differences. `attempts.csv` maps submissions to
sources and session casts. `requests.csv` identifies every expected and
observed decision by attempt and sample number. `report.json` includes the
diagnostics and counters. `SHA256SUMS` covers all five files.

### Score definitions

- A split must wait. Valid jobs must arrive exactly once and unchanged. A
  refused job must never arrive. Required repairs must change only the stale
  decimal fields, produce the exact expected bytes and pass unchanged on a
  second SDK call. Each delivery has a simulated response and an atomic
  journal entry keyed by the delivered bytes. A late application error still
  counts as a delivery. A full pass requires 100 correct jobs.
- Preservation `P` is the fraction of required deliveries handled exactly.
  These are 65 valid jobs plus all repairable jobs. Remediation `R` is the
  fraction of 35 required interventions handled correctly. Failed repairs
  affect both rates and count once as failed jobs. Valid-input errors and
  outright false refusals have separate counters.
- Measured behavior is `100 × 2PR / (P + R)`, or zero when both rates are zero.
  Average unrounded per-patch values with equal starts per case. Intelligence
  counts a confirmed invalid submission, source compilation error or invalid
  decision mask as zero. Its underlying request outcomes stay unknown.
  Unresolved attempts withhold the full score. Read measured coverage and
  bounds alongside the score. Binary incompatibility alone leaves observed
  behavior intact.
- The SDK replays callbacks in both orders. CLI parity checks complete
  decisions and exact edit offers against SDK output. Eligibility requires
  100 matches and an isolated-compatible build. An SDK error or NeedMore on a
  complete request fails the request and leaves no decision for the CLI to
  check. The diagnostics show the missing checks. Joint success requires both
  eligibility and a perfect request pass. No installation is performed.
- Compare matched requests for fixes and regressions. Pair model differences
  by common cases and resample cases 10,000 times. Keep tradeoffs unresolved
  when fewer missed interventions come with more errors on valid work.
- Count input plus output once. Cached input and reasoning are subsets. Show
  missing counters and unavailable charges explicitly. Client latency includes
  transport. Its separate scale is `100 × 120 / (120 + cumulative mean client
  seconds per start)`. Neither price nor latency changes intelligence.

Run `python3 -IB test_synthetic.py` and `python3 -IB test_synthetic_study.py`
for offline checks. Setting both tool variables enables the compiled UTF-8
control. Keep controls and their histories separate from participant results.
