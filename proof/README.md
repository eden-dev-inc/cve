# SDK checks and release evidence

[Source index](sdk-catalogue.csv) · [Project coverage](../projects/INDEX.md) ·
[Build instructions](../docs/sdk-catalogue.md) · [Release requirements](../docs/epatch-standard.md)

The source index binds each of 312 advisory IDs to its single current
callback, SHA-256, version, profile, capabilities and release intake.
A blank migration cell means the advisory has no ledger entry.

| Input or result | What it binds |
| --- | --- |
| [Local controls](local-controls.csv) | Source and case digests, advisory reference and purpose for each of 301 projects |
| [CLI checks](local-checks-2.38.2.csv) | Exact source, vectors, ordered decisions and executable for each measured local run |
| [Sphinx preview](sphinx-preview-2.38.2.csv) | Listener counters or an explicit compile-only result |
| [SDK control results](sdk-control-results.csv) | Nine freshly built modules and [their isolated controls](sdk-controls.rs) |

Check [both SDK digests](../projects/README.md#which-sdk-do-these-modules-use)
and the patch version before comparing results. A local pass verifies only
the listed controls. A compile-only row has no listener counters. An
observation for different inputs must be removed and measured again.

## Lean and release review

No current SDK source has a reviewed Lean binding. Unsigned source plans
and control observations confer no tier. Check the current registrations
without invoking Lean.

```sh
python3 -B scripts/check-lean-proofs.py
```

A new binding requires independent review of the exact candidate digest,
ordered source modules and theorem axiom reports. Include `RequestReadiness.lean`
and the decision or effect proof under the adapter's `proof/` directory.
Pin them in [the replay checker](../scripts/check-lean-proofs.py). The
readiness theorem must name the canonical Rust source digest.

For an approved binding, use the [pinned toolchain](lean-toolchain) with
`--advisory ID --lean-bin DIRECTORY`. Replay checks the compiler version,
treats Lean warnings as errors, audits theorem dependencies and runs
`leanchecker --fresh`. With `--proof-sources NEW_FILE` the command also
writes a deterministic archive after successful replay. Missing bindings
prevent replay and block qualification. Proof authority signatures, exact
artifact reproduction and publication review remain separate gates.
