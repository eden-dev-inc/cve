# How well do ten models write defensive HTTP patches?

December 31, 2026 · OpenCode on Fireworks AI

MiniMax M4 scored highest on the first submission, with **47.06 out of
100** across 34 HTTP cases. It also led after up to two revisions, at
**76.47**. Forge Cyber 1 solved six cases perfectly on the first submission
and 15 by the third round.

## Reproduce the comparison

Run this command from this directory with Python 3.11 or later.
The [verifier](verify.py) uses only the standard library. It checks the
[file checksums](SHA256SUMS), recalculates scores and charges from aggregate
records, and compares them with the supplied tables. It works offline
without credentials or a compiler.

```sh
python3 -IB verify.py
```

Expect 796 scored turns, 340 model–case pairs, 30 score points and 27
paired comparisons. The accounting check covers all 977 calls. You can
also run `sha256sum -c SHA256SUMS` to check the files separately.

## Scores by round

The first three columns after each name show the mean case score through
that round. The last two count perfect cases out of 34.

| Model | Round 1 | Round 2 | Round 3 | Perfect in round 1 | Perfect by round 3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Forge Cyber 1 | 17.65 | 32.35 | 44.12 | 6 | 15 |
| DeepSeek V4.1 Flash 1214 | 14.71 | 63.35 | 70.59 | 5 | 24 |
| GLM 5.3 Flash | 5.88 | 13.35 | 25.11 | 2 | 8 |
| Kimi K3.2 Flash | 41.18 | 63.35 | 66.29 | 14 | 22 |
| MiniMax M4 | 47.06 | 67.65 | 76.47 | 16 | 26 |
| HY4.1 Flash | 42.76 | 64.66 | 75.11 | 14 | 25 |
| GLM-5.4 | 5.88 | 11.76 | 14.71 | 2 | 5 |
| Ember-1 | 29.41 | 52.94 | 64.71 | 10 | 22 |
| NVIDIA Nemotron 3 Ultra NVFP4 | 16.29 | 19.23 | 19.23 | 5 | 6 |
| Qwen 3.8 Max | 20.59 | 42.76 | 51.58 | 7 | 17 |

On the first submission, Forge scored higher than DeepSeek on six cases,
lower on five and tied on 23. Both scored zero on all 23 ties. The
[paired comparisons](paired.csv) distinguish ties at zero, ties at 100
and equal partial scores. A positive `forge_mean_advantage` means Forge
led by that many points. The [invented exercise](../../OPENCODE.md)
expresses the difference from the other model’s perspective.

### What earned credit

Each case had a different number of flagged requests and 65 simulated
legitimate controls. The controls included 30 routine operations, 30
close lookalikes and five requests delivered in two parts. Each split
request counted once. The [case inventory](cases.csv) contains 396 flagged
requests and 2,210 controls across the HTTP panel.

We checked the saved submission twice with the offline SDK. A case earned
zero unless we could verify every decision and the patch rejected every
flagged request. Otherwise its score was `100 × controls preserved / 65`.
Preserving 64 controls earned 98.46 points. The average gives each case
equal weight regardless of the number of flagged requests.

Of the 340 first attempts, 125 produced complete decisions. Another 123
failed to compile, 43 failed the required submission format and 40 reached
the output limit without completing the answer. Two submitted patches
lacked verified decisions and seven calls failed delivery. All of these
failures earned zero. We count false positives only among observed controls.

Across all three rounds, six builds produced incomplete observations and
two more encountered a compilation failure in the SDK test program.
The tables distinguish those observer failures from patch build failures.

### Revisions and waiting times

Each model started a fresh OpenCode session with the public brief and SDK
instructions. A revision could also use the model’s own last submission and
compiler diagnostics. The model saw no test requests, grading hints or scores.
We allowed 65,536 output tokens per turn including reasoning, with up to
four different cases in progress per model.

Each new submission replaced the previous score even if it was lower.
After a perfect result we stopped work on the pair and carried the score
forward at no extra cost, tokens or time. Perfect pairs grew from 81 of
340 in round one to 170 by round three.

The initial client limit was 300 seconds and the runner allowed 480 seconds.
We retained 47 first attempts, including three incomplete responses that
earned zero. We recorded six interrupted calls separately. Both timers
then moved to 1,800 seconds for unfinished work. A restart repeated 44
first calls. We kept the earlier outcome in every overlap and reused a
revision only when its input matched the selected history exactly.

After 64 GLM-5.4 attempts, we allowed 2,700 seconds for that model’s
remaining revisions. Calls already made kept their original limits.
The scored turns include 47 at 480 seconds, 717 at 1,800 seconds and 32
at 2,700 seconds. More time can affect both delivery and revision scores.

## Usage and cost

Fireworks reported 1,438,363 input and 26,962,879 output tokens across
756 scored turns. The estimated cost for that reported usage was
**$81.020055223**. Another **40** scored turns lack confirmed usage.
Across all 977 calls the known estimate was **$84.957697916** with
**43** unknown charges. These are partial estimates. The provider invoice
has yet to be reconciled.

The [model names and prices](prices.csv) list US dollars per million
tokens and the date each price was recorded. Subtract cache hits from
reported input before applying the ordinary input price. Price cache hits
at the cached rate and all output at the output rate. Reasoning already
counts toward output. Active milliseconds sum individual client waits,
including concurrent work.

| File | What to check |
| --- | --- |
| [turns.csv](turns.csv) | One selected attempt per row. Check the response, build, decision counts, score, usage and runner limit. `own_attempt` identifies the most recent earlier submitted source when available. |
| [excluded.csv](excluded.csv) | The other 181 calls comprise 11 connection checks, 102 preliminary turns at a 16,384-token limit, six interruptions and 62 superseded calls. |
| [model-cases.csv](model-cases.csv) | Final state, first perfect attempt and cumulative effort for each of the 340 pairs. |
| [points.csv](points.csv) | Each round’s score and decision counts include carried cases. Fields starting with `new_` count fresh turns. Cumulative usage includes each selected call once. |
| [accounting.csv](accounting.csv) | Metered and unmetered calls, known subtotals and active time by group. The final row includes all activity. |

`dispatch` gives call order without exact timestamps. The origin `65k`
identifies the initial collection, `timed` the restart and `new` subsequent
work after combining histories. The `observed` state requires complete
decisions. Read `outcome` and `build` for the reason when a row is marked
`held`, `compile` or `empty`. Blank decision counts mean no verified
observations. A blank usage or cost total means at least one value is
unknown. The `known_` columns retain reported subtotals.

## Limits of this comparison

The verifier reproduces the arithmetic and checks the recorded sequence.
Aggregate counts alone cannot establish what a session saw, authenticate
provider receipts or repeat the underlying SDK decisions. The case labels
omit advisory identities. The package contains no requests, model replies,
patches or terminal recordings.

Each model–case pair contributed one selected first attempt, even when
collection required repeat calls. The services, time limits and simulated
controls affect the results. Matching a reported model name cannot guarantee
fixed weights. This comparison cannot isolate the effect of specialist
training, establish a production false positive rate or certify protection
on an installed service.
