---
name: eden-patch-offline
description: Prepare and compile local catalogue inputs or verify an existing signed Sphinx patch using independent trust inputs.
---

# Work offline with Eden

For CLI 2.38.0, use [the local project index](../../projects/INDEX.md).
From the repository root run `eden patch build PROJECT` and
`eden patch test PROJECT`. The checked-in SDK and [Linux prerequisites](../../projects/README.md)
allow an offline check. Record the observed decisions, digests and limitations.
For a trusted checkout, `python3 -B scripts/local_projects.py --compile-unlinked`
compiles and inspects the remaining unsigned sources without loading them.
Keep those results separate from [listener checks](../../projects/PREVIEW.md).

## Earlier producer with CLI 2.22.6

Start with the [pinned SDK, compiler and linker](../../docs/sdk-catalogue.md).
Cache the SDK first if you plan to use `eden patch init --offline`. Keep the
project, SDK cache and release outputs in separate private directories.

## Check the catalogue

From the repository root, verify the source index, plans and public layouts.

```sh
python3 -B scripts/check-patches.py
```

See [the offline report](../../docs/patch-readiness.md) for per-advisory
selection, Git history and PR comparison requirements.

For revised guards, check `guard_hold` and the adapter's `epatch/guard.md`.
With a trusted checkout and the pinned archive, run
`python3 -B scripts/test-sdk-controls.py --sdk "$sdk"` on an isolated Linux
host with Bubblewrap. Compare the source and ELF digests to the build under
review. Keep the [limits of this check](../../docs/sdk-catalogue.md#exercise-a-revised-guard)
with the results.

To prepare one project, set `sdk` to the checked archive and `advisory` to
the selected ID. Use a new directory outside the checkout.

```sh
work=$(mktemp -d)
python3 -B scripts/prepare-sdk-catalogue.py --sdk "$sdk" \
  --advisory "$advisory" --output "$work/projects"
```

For HTTP/1, compile the reviewed source with
`eden patch build "$work/projects/$advisory" --compile`. For HTTP/3, use
the preparer's `--compile` option with a fresh output path for the compatibility
build. Neither command asserts a proof, performance result or installed tier.

## Verify existing release bytes

Obtain the proof public key and Patch Contract digest independently.
For an ordinary signed HTTP/1 bundle, run

```sh
eden patch bundle verify release.epatch --proof-public-key trusted-proof-key.der \
  --contract-sha256 "$PATCH_CONTRACT_SHA256"
```

For incremental HTTP/3, use the [profile-specific inputs](../../docs/epatch-standard.md#verification).
For a portable release with an approved replay kit, use a new output directory.

```sh
eden patch bundle replay release.epatch --proof-public-key trusted-proof-key.der \
  --contract-sha256 "$PATCH_CONTRACT_SHA256" --trust replay-kit/trust.json \
  --output verified-local
```

Verification authenticates the archive. Replay also checks the theorem and
reproduces the artifact. Preserve the exact inputs and receipt. Follow
[the release workflow](../../docs/sphinx-epatch.md#current-proof-backed-release-with-cli-2226) for proof preparation.
