# GHSA-34m4-m9fh-gqp5 package inputs

Use [candidate.json](candidate.json) for the SDK and source digests and
[epatch.toml.in](epatch.toml.in) for the known schema 1 fields. See the
[patch page](../README.md) for migration status, measurements and proof links.
These files describe an unsigned candidate.

From the repository root, use the [pinned SDK](../../../../docs/sdk-catalogue.md)
and a new output directory outside the checkout.

```sh
python3 -B scripts/prepare-sdk-catalogue.py --advisory GHSA-34m4-m9fh-gqp5 \
  --sdk "$sdk" --output "$work/project"
```

The [release format](../../../../docs/epatch-standard.md) defines the separate
Runtime package and signed proof bundle.

## Historical Proof V1 rebuild

The local `proof/` inputs and `rebuild.sh` reproduce the earlier artifact.
Keep its SDK pin separate from the candidate SDK. Use Linux x86-64 GNU,
Rust 1.93.1 through Rustup, a GNU C linker, Bubblewrap with user namespaces
and the [original SDK archive](https://raw.githubusercontent.com/eden-dev-inc/cve/737fb1f1c9ff19e4c45293c537d33d0a1a32a45f/sdk/releases/1.0.0/eden-epatch-sdk-1.0.0.tar.gz).
From this directory, choose a new output path.

```sh
bash rebuild.sh /path/to/eden-epatch-sdk-1.0.0.tar.gz /path/to/new/patch.bin
```

The rebuild checks the SDK, compiler, source and output digests. The
[source proof checks](../../../../proof/README.md) apply to their recorded inputs.
