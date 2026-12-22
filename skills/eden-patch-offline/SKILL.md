---
name: eden-patch-offline
description: Prepare and compile local catalogue inputs or verify an existing signed Sphinx patch using independent trust inputs.
---

# Work with a pinned SDK offline

Use Eden CLI 2.38.2 preview, Python 3.11+ and the [protocol SDK setup](../../docs/sdk-catalogue.md#verify-the-sdk).
A new patch starts at `0.1.0`. The SDK is 1.0.0. Verify the entire archive
and manifest digests. Carry the approved archive, compiler and build tools
into a trusted Linux x86-64 GNU environment.

## Check the catalogue

Set `sdk` to the verified archive path. From the repository root, run

```sh
work=$(mktemp -d)
python3 -B scripts/check-patches.py --advisory CVE-2026-102265
python3 -B scripts/prepare-sdk-catalogue.py --advisory CVE-2026-102265 \
  --sdk "$sdk" --output "$work/one" --compile
cat "$work/one/build-results.csv"
```

Review the profile, source SHA-256 and unsigned ELF digest. Use
[the local CLI](../eden-patch-quickstart/SKILL.md) for supported HTTP/1
controls. Use the [SDK controls](../../docs/sdk-catalogue.md#exercise-the-sdk-controls)
only for their named modules. A standalone compilation grants no installed
evidence. Respect guard and release holds.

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
[the release workflow](../../docs/sphinx-epatch.md) for proof preparation.
