# What a successful patch can hide

**29 December 2026 · Eden Research · 9 models · 20 cases · 389 turns**

This folder contains the data behind the report. Start with [points.csv](points.csv)
to plot the three charts, or [turns.csv](turns.csv) to check the arithmetic from
individual attempts. Each model faced the same 20 cases. We stopped a model on a
case at its first confirmed perfect result and ended the study after round three.

| Round | New turns | First confirmed passes | Confirmed passes so far | Unresolved this round |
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
decision counts, model summaries, score bounds, token accounting, prices,
durations and every plotted coordinate. Expect **5,099,409 tokens**,
**$18.25973964** at the recorded rates and **13,106,852 ms** of summed
turn time. Actual charges were unavailable.

## Choose a file

| File | Rows | What one row represents |
| --- | ---: | --- |
| [turns.csv](turns.csv) | 389 | One model, anonymous case and attempt that actually ran. Case codes C01–C20 stay consistent across models within this run. |
| [points.csv](points.csv) | 27 | One model after one round. The three x values share the same score or score range. |
| [patch-attempts.csv](patch-attempts.csv) | 27 | The report’s full round table, including previously solved cases, new outcomes, comparisons to the previous attempt, medians and usage. |
| [first-patch.csv](first-patch.csv) | 27 | The report’s opening attempt for each model in each of three overlapping groups, with the rate card. |

The first round appears in both report tables. Use only `all_20` for total
opening usage. `decided_14` keeps the cases with a verdict for every model,
including build failures. `same_3` keeps the cases with nine runnable answers.
The two smaller groups are sensitivity checks. They never change the line charts.

## Recreate the charts

Group [points.csv](points.csv) by `model` and connect attempts 1, 2 and 3
in order. Each y axis runs from 0 to 100. Use `score` where present. For the
five missing scores, show the interval from `score_low` to `score_high`
and draw any connecting segment to the lower end with a dashed line.
The intervals reflect unresolved outcomes. They have no statistical confidence level.

- **Cost** uses `cumulative_estimated_usd` on a logarithmic scale.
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
2. A compiler rejection (`compile`) or missing submission (`empty`)
   earns zero on both rates. These rows contain no request decisions.
   An interrupted, unverified turn (`held`) leaves the result unresolved.
   Give each unresolved case zero on both rates for the lower bound and
   one on both for the upper bound. Leave the point estimate blank.
3. Average each rate separately across the 20 cases to get R and V.
   Compute **100 × (R × V)^2.5** using the unrounded rates. Report scores
   to nine decimal places, reserving 100 for perfection. Percentages use
   six decimal places. The confirmed pass count is a separate measure.

In the report CSVs, `recorded_block_n` counts flagged requests seen by
runnable submissions and `required_stopped` counts rejections. The
`raw_*` rates pool individual decisions. The `block_*` and `valid_*`
score inputs give equal weight to cases. The `raw_current_*` counts
include only new turns. Improvement and regression compare consecutive
resolved case scores. A pass following an interruption is the first one
we can confirm. The true first pass could have been earlier.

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
