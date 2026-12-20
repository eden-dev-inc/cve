# Eden Patch SDK 1.0.0

This SDK builds HTTP/1 Proof V1 callbacks for Sphinx on Linux x86-64 GNU.
It includes an Apache-2.0 source SDK and a request-head example. This
revision matches the proof worker's MIR optimization level when linking
the callback. The ABI, SDK source files and compiler remain unchanged.

## Build and test locally

Use an Eden CLI pinned to this build. Install Rustup, Bash, GNU coreutils,
a C linker and Bubblewrap with unprivileged user namespaces. Local
development needs no Eden account or license.

```sh
rustup toolchain install nightly-2026-09-17 --profile minimal
eden patch init my-patch
eden patch build my-patch
eden patch test my-patch
```

The first initialization downloads the SDK. Afterward, `eden patch init
another-patch --offline` uses the verified cache. The starter has two
cases in `vectors.json`. If you change only those cases, rerun
`eden patch test my-patch`. After editing `src/lib.rs`, move
`my-patch/patches/patch.bin` to a backup location, then run
`eden patch build my-patch` and `eden patch test my-patch` again.
The build preserves any existing file and the test checks the new bytes.

Check `sdk_manifest_sha256` in the test report against the digest below.
Earlier CLI releases pin their own revision of SDK 1.0.0. Retain those
pins for existing packages. When switching builds, create a fresh project,
carry over the reviewed source and cases, and regenerate the evidence.

## Prepare an installable package

The local test report is unsigned. If it reports `NATIVE_ADMISSION_REQUIRED`,
give the release producer the report, exact source revision and target
Sphinx image. The producer must verify the source and native execution
terms for the same executable, host policy and Patch Contract. For a
verified project, place the returned `epatch.toml` next to `patch.toml`,
rerun `eden patch test my-patch` and check for `import_verified` before
running `eden patch release my-patch`. Host activation requires its own
admission. See [authoring](https://eden.dev/docs/cyber/patch-authoring)
and [Registry publication](https://eden.dev/docs/cyber/patch-registry).

## Verify the standalone SDK

Download the [archive](eden-epatch-sdk-1.0.0.tar.gz), its
[checksum](eden-epatch-sdk-1.0.0.tar.gz.sha256) and the
[release manifest](release.json) into one directory.

| File | SHA-256 |
| --- | --- |
| Archive | `8cb1de445fff57f8a6d552326e3c4f668e9dc87b74d44424d6d1fcd5f271fbfb` |
| Manifest | `9bc54859502b371c6674629536a49746ede29e4b19200a653db456459cb83c20` |

```sh
sha256sum --check eden-epatch-sdk-1.0.0.tar.gz.sha256
sha256sum release.json
```

Compare both digests against your approved pins. The manifest lists the
engine revision, compiler digest and each member of the SDK. The
[previous authored build](https://github.com/eden-dev-inc/cve/tree/eba0312286e480095bbcab0d194ebd0509911288/sdk/releases/1.0.0)
remains available at its original commit.
