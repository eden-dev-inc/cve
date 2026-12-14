# Eden Patch SDK 1.0.0

Use the authored HTTP/1 Proof V1 starter for Eden Sphinx on Linux x86-64 GNU.
The source SDK includes the Apache-2.0 license and a benign request-head
example.

## Initialize and compile with the Eden CLI

Use the Eden CLI build pinned to the archive digest below. Install
`nightly-2026-09-17` through Rustup, Bash at `/usr/bin/bash`, GNU coreutils
and a GNU-compatible C linker. Initialization and compilation require no
Eden account.

~~~sh
eden patch init ./my-patch
eden patch build ./my-patch --compile
~~~

The CLI
checks the public SDK archive and release manifest before creating the project.
After the first download, `eden patch init ./another-patch --offline` uses the
verified SDK cache.

`build --compile` writes an unsigned ELF to `./my-patch/patches/patch.bin`.
Use `--output` to choose a new file. Initialization and compilation refuse
occupied destinations and preserve the existing files. Compilation works
offline once the pinned toolchain is installed.

## Prepare a package for the Registry

For an existing supported project, package its precompiled artifact and
producing metadata with `eden patch build ./my-package --output runtime.tar`.
For a Proof V1 release, use the exact qualified Runtime archive, the matching
signed proof, and the pinned build and replay inputs to prepare the bundle. Set
`PATCH_CONTRACT_SHA256` to the digest of the independently verified signed
Patch Contract. Use the matching proof authority and your enrolled publisher
key for their respective signatures.

~~~sh
eden patch bundle prepare runtime.tar --proof proof.json --build-inputs build-inputs \
  --contract-sha256 "$PATCH_CONTRACT_SHA256" --output prepared
eden patch login
eden patch whoami
eden patch sign --help
eden patch publish --help
~~~

Approve your CLI login in the browser and select your publishing organization.
Use the CLI with its enrolled publisher key. The proof authority signs the
release proof. Before production use, verify the SDK digest against the
independently trusted signed Patch Contract and
follow its proof and admission requirements. See the
[Registry publishing guide](https://dash.eden.dev/customer/patches).

## Download the standalone SDK

Download the [source archive](eden-epatch-sdk-1.0.0.tar.gz) and its
[SHA-256 checksum](eden-epatch-sdk-1.0.0.tar.gz.sha256) to the same directory.
The archive SHA-256 is
`c0189982773c404f42495eea59b6021227454815171cee808874d2ae01d45d1c`.
The [release manifest](release.json) records its exact engine revision,
compiler identity, and per-file digests.

~~~sh
sha256sum --check eden-epatch-sdk-1.0.0.tar.gz.sha256
tar -xzf eden-epatch-sdk-1.0.0.tar.gz
~~~

See the README in the extracted SDK for the pinned compiler recipe.
