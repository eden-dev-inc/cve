# What a successful patch can hide

**29 December 2026 · Eden Research · 9 models · 20 cases · 389 turns**

[Read the study on Eden Research](https://eden.dev/research/what-a-successful-patch-can-hide)
or start with [points.csv](points.csv) to plot the four charts. To check each
score, use the anonymous counts in [turns.csv](turns.csv). Each model faced
the same 20 cases. We stopped each model on a case at its first confirmed
perfect result and ended the study after round three.

**Scoring update.** After the run we assigned zero credit to each interrupted
attempt for that case. This replaces the five score ranges in the
[original analysis](https://github.com/eden-dev-inc/cve/tree/ecd1aa00e99faea9a6adce24ccc0da10d9a6206c/evals/research/2026-12-29).
The 389 turn records, usage and observed decisions are unchanged. A lost
connection tells us nothing about how a patch would have handled a request.

| Round | New turns | First confirmed passes | Confirmed passes so far | Interrupted this round |
| --- | ---: | ---: | ---: | ---: |
| 1 | 180 | 64 | 64 / 180 | 6 |
| 2 | 116 | 23 | 87 / 180 | 10 |
| 3 | 93 | 5 | 92 / 180 | 9 |

## Check the numbers

Run these commands inside this directory with Python 3.9 or newer. The check
uses the standard library, reads only the CSV files and makes no network calls.

```sh
sha256sum -c SHA256SUMS
python3 -I -B verify.py
```

The [checksum list](SHA256SUMS) covers the four CSVs, this guide and
[the verifier](verify.py). Cite the Git commit along with the date to
identify this snapshot. The verifier checks the case sets, stopping rule,
decision counts, model summaries, zero credit for interruptions, token accounting, prices,
durations and every plotted coordinate. Expect **5,099,409 tokens**,
**$18.25973964** at the recorded rates and **13,106,852 ms** of summed
turn time. Actual charges were unavailable.

## Choose a file

| File | Rows | What one row represents |
| --- | ---: | --- |
| [turns.csv](turns.csv) | 389 | One model, anonymous case and attempt that actually ran. Case codes C01–C20 stay consistent across models within this run. |
| [points.csv](points.csv) | 27 | One model after one round. Each chart uses the same score. |
| [patch-attempts.csv](patch-attempts.csv) | 27 | The report’s full round table, including previously solved cases, new outcomes, comparisons to the previous attempt, medians and usage. |
| [first-patch.csv](first-patch.csv) | 27 | The report’s opening attempt for each model in each of three overlapping groups, with the rate card. |

The first round appears in both report tables. Use only `all_20` for total
opening usage. `decided_14` keeps the cases with a verdict for every model,
including build failures. `same_3` keeps the cases with nine runnable answers.
The two smaller groups are sensitivity checks. They never change the line charts.

## Recreate the charts

Group [points.csv](points.csv) by `model` and connect attempts 1, 2 and 3
in order. Plot `score` on the vertical axis from 0 to 100. Each model has
one line with three points on each chart. The horizontal axis changes.

- **Cost** uses `cumulative_estimated_usd` on a logarithmic scale.
- **Attempt** uses `attempt` (1, 2, 3).
- **Tokens** uses `cumulative_total_tokens` on a linear scale.
- **Time** uses `cumulative_wall_ms / 60000` on a linear scale.
  The included `cumulative_minutes` rounds this value to nine decimal places.

For example, GPT-6.3 Astra used 262,391, 385,836 and 412,669 tokens through
the three rounds. Its weighted score went from 11.43 to 76.84 and stayed
there. The last 26,833 tokens bought no improvement on this sample.

## Recalculate the score

Every model starts with a fresh session per case. A retry can use the
model’s own prior work and compiler diagnostics. The model never sees
the scoring requests or verdicts. At each cutoff, keep the first confirmed
perfect patch for solved cases and the latest turn for all others. Never
pick the highest-scoring failure. Each case has equal weight.

1. For an `observed` turn, divide `rejected` by `flagged` and
   `preserved` by `valid`. A miss lets a flagged request through.
   A false positive rejects a valid request. Changes or unusable decisions
   count under `other_flagged` or `other_valid`. A perfect patch rejects
   every flagged request and preserves every valid request unchanged.
2. A compiler rejection (`compile`), missing submission (`empty`) or
   interrupted turn (`held`) earns zero on both rates for that case.
   These turns have no recorded request decisions. Keep the case in
   the denominator. A later verified attempt earns its own credit.
3. Average each rate separately across the 20 cases to get R and V.
   Compute **100 × (R × V)^2.5** using the unrounded rates. Report scores
   to nine decimal places, reserving 100 for perfection. Percentages use
   six decimal places. The confirmed pass count is a separate measure.

The summary files mark this rule with `score_rule=zero_unverified`.
The `score` in the chart file matches `weighted_score` in the round table.
The `unresolved` count in the chart file matches `held` in the tables.
Across attempts 1, 2 and 3, GPT-6 Astra had 0, 5 and 3 interruptions
and scored 10.11, 10.31 and 12.33. GPT-5.6 Luna had 6, 5 and 6
interruptions and scored 2.17, 6.95 and 7.02. The other seven models
had no interruptions.

In the report CSVs, `recorded_block_n` counts flagged requests seen by
runnable submissions and `required_stopped` counts rejections. The
`raw_*` rates pool individual decisions. The `block_credit_pct` and
`valid_credit_pct` inputs give equal weight to cases. The `raw_current_*` counts
include only new turns. Improvement and regression compare consecutive
resolved case scores. A pass following an interruption is the first one
we can confirm. An interruption alone cannot confirm a pass.

## Count cost, tokens and time

Use each turn once, including failures and interruptions. In the round table
unprefixed usage counts only new turns. Each `cumulative_*` value already
includes earlier rounds. Cached input is part of input. Reasoning is part
of output. Add total input to total output once.

The three `usd_per_million_*` fields in [first-patch.csv](first-patch.csv)
record the [OpenAI Codex rate card](https://help.openai.com/en/articles/20001415-chatgpt-rate-card-for-enterprise-usd-pricing)
at Standard speed used on the run date. Multiply uncached input, cached input
and total output by their respective prices, add and divide by one million.
Sum before rounding. The recorded conversion is 25 estimated credits per
dollar. We left billed amounts blank.

`wall_ms` includes client overhead during a turn. The time chart adds turn
durations across cases, including unsuccessful attempts. Parallel calls can
overlap. The sum excludes builds, grading and pauses between turns. It can
exceed elapsed time. The median time to first confirmed pass uses only solved
cases, including their earlier attempts.

## Scope of the evidence

We ran one sequence per requested model and case at default reasoning
settings. Exact model versions were unconfirmed. We chose to stop after
seeing round three. Across 278 runnable submissions we recorded 22,145
offline decisions. Together the 20 cases covered 302 flagged requests and 1,300
simulated valid controls. Each case had 65 controls. All scores
are exploratory. Official score fields remain empty.

This release supports an audit of the reported arithmetic. It cannot
independently verify the labels, reconstruct the original sessions or
establish production protection. Individual requests, case identities,
submissions, session records and recordings stay private to protect the
held-out evaluation.
