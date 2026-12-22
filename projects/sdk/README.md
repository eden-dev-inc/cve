# Eden Patch SDK 1.0.0

The authored HTTP/1 starter is the benign head-observation fixture from the
reviewed engine source. It uses the native HTTP Proof V1 ABI for Linux x86-64
GNU and the exact `nightly-2026-09-17` compiler. Install that toolchain, Bash,
GNU coreutils and a system C linker before building.

With a CLI that pins this SDK, run `eden patch build . --compile` in a new
project to write `patches/patch.bin`. The final compiler call uses
`-Zmir-opt-level=0` to match the proof worker's extraction of the callback.
The SDK library, host adapter, overflow checks and target stay the same.
Compare the resulting bytes with the worker image. The output remains
unsigned until the existing proof and authority workflow checks the exact
ELF, release contract, source, and two authored proof terms.

The archive's `release.json` records its source revision, target, toolchain,
reviewed producer inputs and each member's SHA-256 and byte count. Verify the
published archive against its `.sha256` file before use. Use the SDK version
and digest already bound by an issued package when replaying that package.

The authored builds and the earlier Rust 1.93.1 starter all use SDK 1.0.0.
Identify the exact build by its distribution commit and by the SHA-256
digests of the archive and release manifest. The reviewed engine revision
continues to supply the SDK files without Cargo features.

An earlier compiler recipe can emit a different image from the same source.
When upgrading, regenerate and verify the evidence for the new build.
Keep the original pinned archive to replay existing packages.
