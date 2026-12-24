# Ruby2Shell Case Conversion Overflow Guard

<!-- sdk-catalogue -->
## [GHSA-34m4-m9fh-gqp5](../README.md) · HTTP/1 · unsigned 0.1.0

**Blocked.** Resolve the recorded hold before release.

Start with the [CLI project](../../../projects/ruby2shell-case-conversion-overflow-guard/README.md).
Build and test the callback locally without a proof bundle.
Optional private packaging uses `http1-sdk-isolated-v1`.

- [Source](../../../projects/ruby2shell-case-conversion-overflow-guard/src/lib.rs) · [Module declaration](module.toml)
- Review the [case and refusal counts](../../../projects/INDEX.md) before use.
- Look up `GHSA-34m4-m9fh-gqp5` in the [migration ledger](../../../docs/epatch-migration.csv).

Native release inputs use `native-http-proof-v1` with ABI 1.
Use the [protocol SDK](../../../docs/sdk-catalogue.md) pinned in [candidate.json](epatch/candidate.json).

- [Native Runtime manifest](epatch/epatch.toml.in) and [offline build](epatch/README.md)
- [Release format and evidence requirements](../../../docs/epatch-standard.md)

An unsigned build or a local test grants no proof, verification tier or publication approval.
<!-- /sdk-catalogue -->
