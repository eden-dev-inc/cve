# Ruby2Shell Case Conversion Overflow Guard

<!-- sdk-catalogue -->
## [GHSA-34m4-m9fh-gqp5](../README.md) · HTTP/1 · unsigned 1.0.1

`ruby2shell-case-conversion-overflow-guard` uses `native-http-proof-v1` with ABI 1.
**Blocked.** Resolve the recorded hold before release.

- [Runtime manifest inputs](epatch/epatch.toml.in) and [SDK and source digests](epatch/candidate.json)
- [Original source](src/lib.rs) and [original build metadata](patch.toml)
- [Prepare this candidate](../../../docs/sdk-catalogue.md) with `--advisory GHSA-34m4-m9fh-gqp5`. See the [release format](../../../docs/epatch-standard.md).
- Look up `GHSA-34m4-m9fh-gqp5` in the [migration ledger](../../../docs/epatch-migration.csv).

### Proofs and measurements

These records describe earlier work. They do not qualify or benchmark this candidate.

- Lean sources include [EarlyScan](proof/EarlyScan.lean) and [RequestReadiness](proof/RequestReadiness.lean).
- The [case study](../../../docs/case-studies/GHSA_34m4_m9fh_gqp5.md) describes the original test scope and limits.
- Benign requests (Tier 2, client wall clock including the network hop, n=20) had mean 13.7 ms, p50 10.8 ms and p95 21.4 ms.
- Refused requests (Tier 2, client wall clock including the network hop, n=15) had mean 0.5 ms, p50 0.5 ms and p95 0.6 ms.
<!-- /sdk-catalogue -->
