# What a successful patch can hide

**30 December 2026 · Eden Research · 9 models · 34 HTTP cases · 703 turns**

[Read the report](https://eden.dev/research/what-a-successful-patch-can-hide) or use
[points.csv](points.csv) for the charts. The inventory covers 35 studies. OpenSSH (C35) uses a different protocol. Its five records contribute no turns or points to this HTTP comparison.
Of 306 model–case pairs, 141 reached a confirmed perfect result by the third attempt.

## Compare scores

| Model | Attempt 1 | Attempt 2 | Attempt 3 | Perfect out of 34 |
| --- | ---: | ---: | ---: | ---: |
| GPT-6.3 Astra | 58.82 | 88.24 | 88.24 | 30 |
| GPT-6.2 Astra | 34.98 | 65.11 | 75.38 | 24 |
| GPT-6 Sol | 59.05 | 59.05 | 72.90 | 22 |
| GPT-6.1 Sol | 28.01 | 49.05 | 60.77 | 19 |
| GPT-5.6 Luna | 20.59 | 38.24 | 41.18 | 14 |
| GPT-6.2 Sol | 20.41 | 40.23 | 39.50 | 9 |
| GPT-6 Astra | 35.93 | 42.08 | 39.50 | 12 |
| GPT-6.1 Terra | 11.49 | 21.18 | 28.24 | 6 |
| GPT-6 Luna | 19.28 | 26.11 | 26.11 | 5 |

| Round | Turns issued | Newly perfect | Perfect to date | Unverified this round |
| --- | ---: | ---: | ---: | ---: |
| 1 | 306 | 86 | 86 | 11 |
| 2 | 220 | 43 | 129 | 17 |
| 3 | 177 | 12 | 141 | 17 |

Each case has 4 to 53 recorded examples the patch must refuse and 65 simulated valid controls it should preserve. There are 396 flagged examples and 2,210 valid controls across all 34 cases. The controls cover 30 routine operations, 30 similar valid operations and five split deliveries per case. The study counts a split delivery once.

A single missed or unconfirmed refusal gives the case zero. If the patch refuses every flagged example, it earns 100 times the number of valid controls preserved divided by 65. For example, preserving 64 earns 98.46 points. An empty, unbuildable or unverified turn earns zero without adding any observed decisions. The score is the arithmetic mean of the 34 case scores, calculated before rounding. A perfect result requires every decision to be correct.

Stop at the first confirmed perfect result for that pair and carry it forward. For the other pairs use the current turn, even when a revision scores lower. An interruption consumes a numbered attempt. A later success shows when the first perfect result was confirmed, which can differ from when it was first achieved.

## Reproduce the comparison

Run these commands in this directory with Python 3.10 or later. Verification requires no network, dependencies or model calls.

~~~sh
sha256sum --quiet -c SHA256SUMS
python3 -IB verify.py
~~~

The verifier checks the original turn prefix, assignment coverage, stopping rule, decision counts, token accounting and cost estimates. It recomputes the five result tables and checks every field. The totals are 36,073 measured request decisions, 8,103,013 input tokens, 949,691 output tokens and 9,052,704 combined tokens.

- [Inventory](inventory.csv) lists C01–C20 from the December 29 run, C21–C34 added on December 30 and the separate OpenSSH study (C35).
- [Turns](turns.csv) has one row per issued turn. Only observed turns have decision counts. A miss is a flagged example that continued. A false positive is an explicit refusal of a valid control. Other incorrect actions have separate counts.
- [First attempt](first-patch.csv) shows the opening scores and the fixed price schedule. [Round detail](patch-attempts.csv) separates newly issued turns from cumulative resources and the current outcomes, including carried successes. The score column in both files is named `weighted_score` for compatibility.
- [Chart data](points.csv) has three cumulative points per model. [Cohorts](cohorts.csv) separates the earlier 20, the additional 14 and the combined 34 cases. [Round totals](rounds.csv) counts issued turns once at each step.

Cached input is included in input, and reasoning is included in output. We applied the original December 29 per-million rates separately to uncached input, cached input and output. Total estimated cost was USD 30.91353394. Actual charges are unknown. Model time sums the elapsed duration of each call, including calls that overlapped. Neither resource use nor price affects the score.

## What the data establish

The first 389 records in [turns.csv](turns.csv) match the [December 29 archive](https://github.com/eden-dev-inc/cve/tree/249f405f57134a8cb218d1f12e8c352019783eda/evals/research/2026-12-29) byte for byte. We added 314 turns on 14 new HTTP cases. All cases here use the same per-case scoring rule. The original CSVs used an aggregate power function. The December 29 article and this release apply the stricter case rule above. For a consistent comparison use the recomputed earlier scores in [cohorts.csv](cohorts.csv).

Each model received a public advisory summary, the software and version, and the SDK contract. A revision could use its own last available source and compiler diagnostics. The model saw no hidden requests or grades. Some retries had no earlier source to revise. We collected each submission through a fresh signed-in client session and used OpenCode to replay recorded responses offline when available. For a runnable patch to earn credit, a repeat check had to reproduce its decisions.

This is an exploratory offline study with one start per pair. The initial study chose its stopping limit after observing the third round. The additions used that limit from the start. Collection dates and case mix differ, and a provider may change the model behind an identifier. Two studies have software version caveats. Two others retain nonstandard framing or text status metadata. Expected decisions follow the saved records. The controls are simulations. These results cannot establish deployment readiness or a customer false-positive rate.

These files support a score audit. The underlying requests, source submissions, identities and recordings remain private.
