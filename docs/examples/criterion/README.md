# Check the Criterion harness

This locked example exercises the benchmark interface on a synthetic method
comparison. It does not load a module or measure a particular CVE.

Use a trusted Rust 2024 toolchain with the locked dependencies cached. From
the repository root, run this smoke check in a disposable output directory.

```sh
work=$(mktemp -d) &&
CARGO_TARGET_DIR="$work/target" cargo test --offline --locked \
  --manifest-path docs/examples/criterion/benchmarks/Cargo.toml --bench patch -- --test
```

Expect `Testing sample_method` and `Success`. This smoke check produces no
patch performance result. Keep benchmark code out of privileged release jobs.

## Measure your own change

1. In a trusted local project, copy the `benchmarks/` directory and add the
   [benchmark table](epatch.toml) to the existing authoring manifest.
   Preserve its other fields. Replace the synthetic comparison with the
   exact reviewed function and a representative, sanitized input.
   Give the case the same name in `bench.rs` and `epatch.toml`.
2. Review the code and dependency lock before executing them. With the
   exact qualified Runtime TAR, use `eden patch bench ./my-patch --runtime runtime.tar`.
   Preserve the [author-reported result](../../epatch-standard.md#optional-criterion-measurements)
   with its inputs. Never attach this sample as evidence for a patch.
3. Compare repeats on the same host and workload. Record CLI and compiler
   versions, CPU, target, flags, input and Runtime digests, case, repetitions,
   baseline, mean and median in picoseconds. Record missing values as unknown.
   Collect p50 and p95 only from a separate latency run with its own sample
   count, instrument, units and deployment conditions.

## Model comparisons

[Check the twelve references](../../../evals/check_catalogue.py) with
`python3 -IB evals/check_catalogue.py .`. This checks case inputs only.
The [sphinx-002 round](../../../evals/rounds/sphinx-002.json) uses Pi 1.10.0
and three attempts per case. Its grading CLI and evaluator hashes are unset.
Keep the round unchanged and report source collection separately. For scored
comparisons, freeze CLI, SDK, evaluator and software image digests before
running a new round. Include every attempt, allowed traffic, false positives,
observed protection, time, tokens, cost and patch size. Require independent
reproduction before ranking.
