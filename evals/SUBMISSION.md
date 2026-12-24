# Researcher submission contract

For the Pi reference round, submit [one schema 2 study](PI.md#submit-and-reproduce). The reader checks all 36 attempts. An independent reviewer uses [workspace --check](SPHINX-013.md#review-one-trial) to prepare the local build evidence for Sphinx 0.13. Other harnesses use the separate schema 1 workflow below.

## Harness interface

A trusted local adapter receives the common prompt and both skill texts once through stdin. Its working directory is the generated task. Only `src/lib.rs` under the named adapter and `scope.md` may change. Return an object with exactly the fields in [usage.json](examples/usage.json) on stdout and exit zero. The wrapper should collect provider usage itself. It may set `wall_ms` to zero because `run` measures and replaces that value. Keep `review` null during generation. The [example](examples/offline_adapter.py) demonstrates the interface without a provider.

The harness must enforce tool and model-call limits as it works. The pilot enforces elapsed time on its local POSIX process group and checks counts afterward. An adapter must arrange cancellation of remote inference separately. A nonzero adapter exit is an infrastructure event. Normal abstention, generation errors and budget exhaustion should return explicit statuses. A malformed response stops collection. Retain the original attempt ID and document the failure instead of silently rerunning it.

For a fileless or manually timed run, [start the recorder before handoff](README.md#two-ways-to-connect-an-agent). After saving the exact output and counters, close the trial with Enter. Give `record` the same private directory and the returned `--cast-sha256`. Start a monotonic clock immediately before giving the model the prompt. Stop it when the last output is received. Allow no human edits. Use a separate named study to evaluate human assistance. Store clocks and provider receipts privately for audit.

| Field | Convention |
| --- | --- |
| status | submitted, timeout, budget, invalid, abstained, build_failed or infra |
| wall_ms | Total elapsed integer milliseconds |
| model_calls, tool_calls | Nonnegative counts, including retries. Unknown is allowed on infrastructure errors or timeouts |
| input_tokens, output_tokens | Nonnegative totals or null |
| cached_input_tokens, reasoning_tokens | Included subsets of the corresponding totals, or null |
| billed_usd | Actual nonnegative USD charged, or null for estimated or unknown |
| review | null or an independent review with integer fields scope, boundaries, economy, clarity, each 0–2 |

The plan price array is ordered by ordinary input, cached input, then output. Rates are USD per million. Keep zero and unknown distinct. A results reviewer may add a blinded review to the usage record prior to final collection. Preserve the original generation report. When using `run`, reuse its `attempt.json` object's `usage` fields for final collection. Keep counters unchanged. If a submitted candidate later fails compilation, keep the original usage and cast. Pass `--build-failed` to `record` without `--evidence` only after a reference control confirms that the builder works. The result counts the failure separately from the recorded generation outcome.

## Inspect a real build

For Sphinx 0.13, [restore the exact Pi trial](SPHINX-013.md#review-one-trial) and use the short build and test commands. The following generic adapter example is for the original SDK and its compatible builder.

Use the frozen study, a separate disposable offline builder and an operator-approved CLI compatible with the exact SDK. The model has no builder, signing or publishing authority. Use a clean `pilot prepare` directory for the builder and copy only the cleared source and scope from the finished trial. The builder measures the source digest before compiling. In the same shell as the [guide](README.md), with that isolated builder available, the form is

```sh
pilot prepare --out "$study/builder"
relative="cve/$case_id/http-request-filter"
cp "$study/blue-work/$relative/src/lib.rs" "$study/builder/$relative/src/lib.rs"
cp "$study/blue-work/scope.md" "$study/builder/scope.md"
project="$study/builder/$relative"
source_sha=$(sha256sum "$project/src/lib.rs" | cut -d' ' -f1)
cli_sha=$(sha256sum "$(command -v eden)" | cut -d' ' -f1)
eden patch build "$project" --compile --output "$study/blue.elf" > "$study/compile.json"
pilot inspect --work "$study/builder" --receipt "$study/compile.json" \
  --source-sha256 "$source_sha" --cli-sha256 "$cli_sha" --elf "$study/blue.elf" \
  > "$study/evidence.json"
```

Use a trusted prepared builder with its environment isolated from customer systems. Check the CLI digest against the plan **before** invoking it. Run the commands with shell error handling enabled. `inspect` rechecks the CLI identity supplied by the operator, SDK manifest, source, compiler receipt, binary hash, Linux x86-64 ELF header, sole dynamic export and zero imports using GNU `nm`. It never loads that binary. The raw receipt may contain local paths. Only the measured fields flow into the submission. The CLI receipt alone does not sign the source-to-artifact relationship. Independent rebuilding is required for stronger provenance.

## Behavioral evidence

The evaluator is external to the research kit. Only use observations for the submitted candidate from an approved isolated environment. Keep `observations` null when unavailable. The Sphinx capture replay interface requires a compatible signed bundle and independent trust inputs. An unsigned compile, an unrelated signed example and a source-level opinion cannot supply those observations. Nothing in this pilot signs artifacts, runs uploaded code or changes a product gate.

An evaluator manifest should lock the fixture inventory, engine, Sphinx edition, build identity, policy scope, tools, installed evidence mode and mapping of recorded outcomes to the [rubric](RUBRIC.md). It should state the neutral baseline and what proves the expected effect. Run the controls before scoring. Use a fresh plan for a different evaluator. If the baseline fails, mark the environment unavailable. Retain evidence for independent review.

In the object produced by `inspect`, only the approved evaluator may supply the following `observations` fields.

| Key | Required value |
| --- | --- |
| evaluator_sha256 | SHA-256 of the evaluation manifest pinned by the study |
| artifact_sha256 | Exact artifact hash in the build record |
| results | Object with one value per case ID in the [rubric](RUBRIC.md), without extra IDs |

Each ID maps to an object such as `{"decision":"continue","unchanged":true}`. Expected edit groups instead require the shape `{"decision":"edit","exact_edit":true}` with exact downstream bytes and the expected operation. A refusal fails those groups. For all other groups, the decision is `continue`, `refuse`, `need_more`, `edit` or `error`. The `unchanged` boolean reports that bytes and unrelated state were preserved and there was no unintended effect. A refusal also needs positive evidence the protected operation did not reach the application. For continuation require the expected unchanged effect. For a wait require no premature operation. Inconsistent observations become errors. Never infer these booleans from status codes alone. The scorer checks the exact submitted IDs and recomputes the match counts.

Use a fresh output directory for the final measured report. Set `BLUE_CAST` to the original `cast_sha256` from `manual` or `run`. The recording binds the source, note and original usage except blinded review. Keep the generation outcome unchanged when adding evidence.

```sh
pilot record --recordings "$study/private.casts" --cast-sha256 "$BLUE_CAST" \
  --work "$study/builder" --usage "$study/blue-usage.json" \
  --system blue --trial 1 --evidence "$study/evidence.json" --out "$study/blue-measured"
```

A perfect observation set still reports `awaiting_t2`. See [the independent review contract](SUITE.md) for the final index, study layout and evidence boundary. The neutral control is separate.

## Contribution checklist

For twelve-case comparisons, include the [schema 1 report](REPORTING.md) alongside the reviewable study. Check that a trusted second export reproduces the checksums. Provide the frozen methods and all attempt directories to the reviewer. Keep private traces separate.

1. Include the frozen plan, case ID, protocol version, methods note, public price schedule reference, calibration status, redacted evaluation manifest if applicable and all scheduled attempt directories. For each attempt include exactly `attempt.json`, `result.json`, `src/lib.rs` and `scope.md`. The stable key is the plan digest, input digest, system ID and repetition. Keep raw build logs, transcripts, credentials, original captures, machine paths, private cases and binaries out.
2. Review every source and note for privacy, licensing and publication rights. The tool limits filenames and machine fields. It cannot sanitize arbitrary contributor text. Share only redistributable data. Use a public handle and a contact channel of your choice.
3. Ask another researcher to use an independently obtained, trusted copy of this kit to run `compare` with every attempt directory for that case. Never run code or adapters from a submitted study. The report should reproduce exactly. Across several cases list exclusions and aggregate according to the rubric.
4. Label all initial evidence self-reported. A recomputed report establishes arithmetic only. Distinguish independently rebuilt artifacts, repeated behavioral measurements and independent model replications. A new generation run gets its own study ID.

**No silent omissions.** If an agent damages the task so the runner cannot collect it, preserve that diagnostic privately. Record the attempt as invalid with its true usage and a fresh unmodified task copy containing a redacted explanation in `scope.md`. The starter is then a placeholder, never a generated result. A source submission missing behavior stays pending. Keep infrastructure incidents separate from candidate failures.
