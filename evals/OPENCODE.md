# Audit a defensive patch comparison with OpenCode

For measured results, [reproduce the December 31 comparison](research/2026-12-31/README.md).
Its verifier reads the study tables, including the longer timer on a subset of revisions.

The exercise below uses **invented data** for ten anonymous model slots
on 34 HTTP cases. Its [offline verifier](opencode_audit.py) checks the history
and arithmetic without a network connection, submitted code or an account.
Neither verifier launches OpenCode. The [Pi workflow](FIREWORKS.md) stays separate.

## Reproduce the example

From `evals/`, use Python 3.11 or later with its standard library.

```sh
python3 -IB examples/opencode_example.py | python3 -IB opencode_audit.py
python3 -IB test_opencode_audit.py
```

Expect the label `INVENTED`, 340 histories, 20 retained first attempts,
two interruptions and two excluded events. The tables show 30 score points
and 27 paired comparisons. Add `--json` to the verifier to see selected
event IDs, control counts, outcomes, usage and missing values.

Follow slot 1, case 1 through the [example generator](examples/opencode_example.py).
The first submission misses one flagged rejection. A second history for
that pair includes a perfect revision, but it starts from a later submission.
The verifier excludes events 343 and 344 and keeps the original history.

| Attempt | Selected event | Verified outcome | Case score |
| --- | --- | --- | --- |
| 1 | 1 | One missed rejection, 65 controls preserved | 0 |
| 2 | 345 | All flagged requests rejected, 52 controls preserved | 80 |
| 3 | 346 | All flagged requests rejected, 65 controls preserved | 100 |

Slot 1, case 2 scores 100 immediately. It contributes one event and one
charge across all three rounds. Slot 2, case 1 appears perfect on its first
submission but verification fails, so it earns zero before its revision.
The tests also try to charge a second attempt after a perfect first. The
verifier refuses that history.

## Collect comparable evidence

1. Freeze the case briefs, SDK, evaluator, hidden observations, model slots
   and reference slot before comparing submissions. Use the same 396 flagged
   observations across the 34 cases for every slot, plus 65 simulated
   legitimate controls per case, or 2,210 controls in total.
2. Start a fresh isolated OpenCode session for each attempt. Give it only the
   public brief and SDK. Request one defensive submission. A revision may
   also use its own earlier source and compiler diagnostics. Withhold hidden
   cases, grading hints, scores and other submissions. Limit output to
   65,536 tokens including reasoning. Run up to four different cases at once
   and keep attempts for one pair in order.
3. Keep terminal evidence, source, diagnostics and provider receipts private.
   Build in isolation and repeat the SDK observations offline. Check that
   each decision agrees across runs. Set `verified` to false if even one
   decision lacks confirmation. An offline decision score alone establishes
   no installed protection or application effect.
4. In this example the client starts with a 300-second limit and the runner
   with 480 seconds. Freeze a retention manifest before extending both
   timers to 1,800 seconds for unfinished work. Keep every completed first
   attempt, even if some slots have yet to finish one. Account separately
   for interrupted dispatches and their usage, then finish those pairs.
5. Where histories overlap, take the earliest completed first attempt and
   then the earliest revision based on the selected predecessor. Keep
   failures in that sequence even if a later alternative scores better.
   Stop at the first perfect result or after two revisions.

## Reconstruct the scores

One missed rejection or one unverified decision gives the whole case zero
credit. Otherwise the case score is `100 × preserved / 65`. Each round
uses its own attempt, even if the score falls. A perfect score carries
forward with zero additional tokens, cost or time. The verifier reconstructs
these carries automatically.

Each case has equal weight. Sum the credited controls and multiply by
`100 / 2210` for a slot’s score in that round. For each of the nine peers,
subtract slot 1’s score and count wins, ties and losses on the same cases.
The verifier compares whole counts before rounding for display.

## Read the input and accounting

The verifier reads one JSON object from standard input. Use `kind` equal to
`invented` for examples or `anonymous` for independently prepared counts.
The `flagged` array gives the 34 positive flagged counts in case order.
The `retention` manifest lists `completed` and `interrupted` original
dispatches separately. Each list contains `[id, slot, case]` triples in
event order. The verifier checks both lists against the original events
and derives the counts from them.

Each object in `events` uses the following fields.

| Fields | Meaning |
| --- | --- |
| `id`, `slot`, `case`, `attempt` | Unique positive event number in completion order, model slot 1–10, case 1–34 and attempt 1–3 |
| `previous` | Earlier event ID for the preceding attempt on the same pair, or `null` for a first submission |
| `client_s`, `runner_s` | Timer settings in seconds for this dispatch |
| `status` | Use `observed` for decision counts or `interrupted` for an unfinished original dispatch |
| `rejected`, `preserved`, `verified` | Only for `observed`. Count flagged rejections and preserved controls, then record agreement as a Boolean |
| `input_tokens`, `cached_input_tokens` | Reported input and the subset served from cache |
| `output_tokens`, `reasoning_tokens` | Reported output and the reasoning subset |
| `wall_ms`, `estimated_nano_usd` | Elapsed milliseconds and a separately supplied estimate in billionths of a US dollar |

Four other statuses record completed attempts that earn zero. Use
`service_error` for failed delivery, `invalid_format` for an unusable
submission, `compile_error` for a build failure and `observer_error` when
the evaluator could not produce observations. Omit decision fields for
these failures. A missing required attempt makes the audit incomplete.

Use nonnegative integers for usage, time and cost. Use `null` when unknown.
Calculate estimates separately using the applicable prices, counting each
token once. Leave the estimate unknown if prices or necessary counters are
missing. An estimate is separate from an invoice.

The tables accumulate selected attempts through each round. Wall time sums
individual dispatch durations, which can overlap. A value such as `?1` means
one missing value prevents a total. JSON includes the known subtotal and
missing count for each metric. Interrupted and excluded events have their
own accounting outside the score points. Check the original evidence
privately to establish ordering, completeness, costs and observation quality.
