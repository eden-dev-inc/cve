# Prepare the patch catalogue offline

Start at the repository root with Python 3.11 or later. This check needs no
network, credentials or running service.

```sh
python3 -B scripts/prepare-sdk-catalogue.py
```

The [source index](../proof/sdk-catalogue.csv) covers all 312 patch directories,
including the GHSA. Each row binds the original Rust source to its prepared
source digest, candidate version, schema, profile, export and capability mask.
Preparation checks the entire index even when you request a single project.

| Inputs | Preparation | Remaining decision |
| --- | --- | --- |
| 300 historical HTTP/1 filters | Verify the reviewed port and move the callback into the SDK host | Preserve the 287 pending and 13 blocked entries and their individual reasons in the [migration ledger](epatch-migration.csv) |
| Five later HTTP/1 filters | Retain each authored callback | Review each as a new entry |
| Seven later HTTP/3 filters | Retain each complete-request HTTP/3 v1 adapter | Review the native producer and target independently |

## Build unsigned modules

Use Linux x86-64 GNU with Bash, GNU coreutils, binutils, a C linker and rustup
with nightly-2026-09-17 for x86_64-unknown-linux-gnu already installed. Use a
local copy of the [exact SDK 1.0.0 archive](https://raw.githubusercontent.com/eden-dev-inc/cve/eba0312286e480095bbcab0d194ebd0509911288/sdk/releases/1.0.0/eden-epatch-sdk-1.0.0.tar.gz).
Earlier archives share the version number. The preparer verifies these SHA-256
digests and every SDK member before writing a project.

| File | SHA-256 |
| --- | --- |
| SDK archive | c0189982773c404f42495eea59b6021227454815171cee808874d2ae01d45d1c |
| release.json | d22268e356d52b6baf56b82c52b54a786a2a1b5d1dbbae592811e91a3a76d0bd |

Use a new private output directory outside the checkout. With the archive in
Downloads, this command prepares all sources, builds each unsigned ELF and
checks its architecture, sole ABI export and zero imports without loading it.

```sh
work=$(mktemp -d)
sdk="$HOME/Downloads/eden-epatch-sdk-1.0.0.tar.gz"
python3 -B scripts/prepare-sdk-catalogue.py \
  --sdk "$sdk" --output "$work/catalogue" --compile
```

Inspect the source and ELF digests in build-results.csv under the output
directory. A failed build leaves a failed row and returns a nonzero status
after the remaining builds. Use a fresh output directory for a retry.

For a single HTTP/1 project with a CLI that pins the same SDK, let the CLI
invoke the producer. This example reuses the shell variables above.

```sh
python3 -B scripts/prepare-sdk-catalogue.py \
  --sdk "$sdk" --output "$work/single" --advisory CVE-2025-24813
eden patch build "$work/single/CVE-2025-24813" --compile
```

HTTP/1 uses the SDK's safe callback host. The SDK owns the exported entry
point, panic handler and ABI bridge. The adapter keeps reviewed helper
functions, decision permissions and readiness checks. Immutable slice reads
use safe indexing. A local comparison helper keeps byte comparisons inside
the module without linking a system library.

HTTP/3 uses the SDK's native HTTP/3 v1 types and a separate compatibility
build. Its Registry profile is http3-native-incremental-v1. The editor-facing
protocol name is native-http3-semantic-v1. Never feed this module to the
HTTP/1 compiler or use the compatibility build as production provenance.

## Review and handoff

The generated candidate.json contains build inputs for the complete beta
package schema 1. The authored SDK's native manifest version 3 and ABI
revision 1 are independent of the package schema. Version 1.0.1 is proposed
for these sources. Check version availability when releasing.

Keep the original release, proof and inspection records bound to their
original bytes. Review the advisory-specific behavior on the new artifact
and collect fresh evidence for any qualification claim. Resolve each hold
before publishing the affected advisory. The twelve unlisted entries need
individual intake. The build generates no publisher assertion, signed
manifest, proof, runtime receipt or Registry version ID.

Follow the [maintainer handoff](../CONTRIBUTING.md#maintainer-handoff) and
[signed release process](sphinx-epatch.md) when the compatible CLI and
Registry are available. Keep build outputs outside Git. Record a version
only after the Registry accepts it and the downloaded bytes match.

For an intentional source change, regenerate the proposed index outside
the checkout and review the affected rows before replacing the tracked CSV.
Then run the offline regressions.

```sh
python3 -B scripts/prepare-sdk-catalogue.py --emit-index > "$work/proposed.csv"
diff -u proof/sdk-catalogue.csv "$work/proposed.csv"
python3 -B scripts/test-prepare-sdk-catalogue.py
```
