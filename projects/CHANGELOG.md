# Local project kit

## Unreleased

### 1.0.0 · EDEN-4794

The first version adds checked-in CLI projects for 301 of the 312 catalogue entries, a shared SDK, independently specified expected decisions and an [index of unsupported or withdrawn entries](INDEX.md). This kit has its own version. It leaves the SDK, patch versions and publication ledger unchanged.

#### Verification record

On Linux AMD64 with Eden CLI 2.38.0 and the pinned Rust nightly, a clean Git export ran `eden patch build` and `eden patch test` for every linked project. Each test rebuilt the same executable and reported `isolated_compatible` with no assigned tier. See the [per-module results](../proof/local-checks-1.0.0.csv) for hashes, counts and expected refusals.

| Observation | Count |
| --- | ---: |
| Projects that built and passed their cases | 301 |
| Projects with both decisions checked | 39 |
| Projects with only continuation checks | 262 |
| Expected continuations | 695 |
| Expected refusals | 44 |
| Total cases | 739 |

The 301 sources produced 285 distinct executable digests. Different advisories can compile to the same bytes. Identify a result by its advisory, source, vectors, toolchain and executable together. Do not reuse evidence between projects.

- CLI 2.38.0 preview executable SHA-256 was `c1d0065ee3366f1f474d60e8987a46a814f2a29a116b67ba1dafcab4dd813370`. A release build can have a different executable digest.
- The [Sphinx 0.13 listener comparison](PREVIEW.md) used a later CLI 2.38.0 build. It reproduced all of the local decisions and executable hashes. The index distinguishes listener observations from compile-only results and marks changed inputs as unmeasured.
- SDK archive SHA-256 was `8cb1de445fff57f8a6d552326e3c4f668e9dc87b74d44424d6d1fcd5f271fbfb`. The [manifest](sdk/release.json) includes the compiler digest.
- The PyJWT example also passed the in-memory packaging check with temporary example metadata. The local release created the unsigned Runtime and source archives.

These observations cover the recorded HTTP/1 inputs only. They do not establish CVE mitigation, full application compatibility, an installed tier, a new Lean proof, a publisher signature or Registry availability. The CSV is a historical snapshot. Repeat the check whenever the inputs change.
