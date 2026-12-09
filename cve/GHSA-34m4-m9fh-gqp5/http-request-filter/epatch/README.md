# GHSA-34m4-m9fh-gqp5 Proof V1 build inputs

This directory contains the defensive Rust source and compiled SDK pin for
the Tomcat Proof V1 rebuild. The port preserves the original evaluator
byte for byte, uses the Proof V1 export, and drops the unused edit
capability. The [Lean decision model](../proof/EarlyScan.lean) and its
[source binding check](../../../../proof/README.md) cover the same evaluator.

On Linux x86-64 GNU, install Rust 1.93.1 through Rustup, a GNU C linker,
and Bubblewrap with user namespaces. Download the
[public SDK 1.0.0 archive](https://raw.githubusercontent.com/eden-dev-inc/cve/737fb1f1c9ff19e4c45293c537d33d0a1a32a45f/sdk/releases/1.0.0/eden-epatch-sdk-1.0.0.tar.gz).
From this directory, build to a new output path.

```bash
bash rebuild.sh /path/to/eden-epatch-sdk-1.0.0.tar.gz /path/to/new/patch.bin
```

The rebuild checks the SDK archive, compiler, defensive source, compiled
SDK and final ELF against their qualified digests. It emits the artifact
only after the digest matches. The source and SDK pin use the paths
expected in the signed bundle's build inputs.

Follow the [signed .epatch workflow](../../../../docs/sphinx-epatch.md) to
bind the exact artifact and replay inputs to the selected Patch Contract.
The release requires the contract-authorized Lean export, the current
producing manifest and the signed Runtime and outer bundle evidence.
