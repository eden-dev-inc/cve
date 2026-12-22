# Prepare the patch catalogue offline

Using the CLI 2.38.0 preview to test a module? Open the [local project index](../projects/INDEX.md)
and use [build and test](../projects/README.md). This page preserves the
separate historical producer and its SDK archive for existing evidence and HTTP/3 work.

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
| 300 historical HTTP/1 filters | Verify the reviewed port, derive the SDK callback and apply six source revisions | Preserve the 287 pending and 13 blocked entries and their individual reasons in the [migration ledger](epatch-migration.csv) |
| Five later HTTP/1 filters | Retain the originals and apply the [NemesIIS revision](../cve/CVE-2026-142748/http-request-filter/README.md) | Review each as a new entry |
| Seven later HTTP/3 filters | Check compatibility and correct two incomplete-input declarations | All seven have explicit coverage holds. Each needs a target-specific fix and the matching producer before release. |

Use the [offline check](patch-readiness.md) to see intake and the next step for
an advisory before preparing a build.

## Repair a guard

Keep the historical source, ABI pins and proof files intact. For a new SDK
revision, copy the prepared callback to the adapter's `epatch/guard.rs` and
edit that file. Add the advisory to [sdk-revisions.json](../proof/sdk-revisions.json)
with the previous prepared source SHA-256, the next patch version and the
decision mask. The preparer first reconstructs the old candidate, checks that
digest and then copies the replacement byte for byte. The source index binds
the new digest. An override cannot add editing rights. An HTTP/3 callback
which returns `NeedMore` must include that right in its mask.

Review the new index and [refresh the layouts](#refresh-the-public-layouts).
For example, the header edit for CVE-2025-29927 now uses the
[revised callback](../cve/CVE-2025-29927/http-request-filter/epatch/guard.rs).
The original evidence still describes the previous source. Rebuild and
test the exact new bytes and obtain matching admission evidence.

A `guard_hold` in `candidate.json` means **do not deploy**. You can build a
held source to measure the gap. Each held advisory links to its scope and
remaining work. A rejection on every input fails the preservation check.
An HTTP/3 field limit cannot certify internal HTTP/2 connection behavior.
The [terminal fixture](../cve/CVE-2026-39987/http-request-filter/epatch/guard.md)
also remains on hold. Its HTTP write test does not exercise WebSocket authentication.

Some historical examples deny a whole operation, including legitimate
requests. Inspect the method and path before using one. A `deployment.json`
with `status` set to `native_inputs_only` records the original source identity.
It has no declarative policy. The HTTP structure parser supports `deny`,
`header_absent`, `json_members_absent` and `media_type`. For native code,
use the [Runtime package path](#complete-a-runtime-package).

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

### Exercise a revised guard

On Linux x86-64, install Bubblewrap with support for private user namespaces.
Run this command in a trusted checkout with the same pinned tools. The
ordinary catalogue check and `--compile` leave the ELF inert. This separate
command loads each freshly built replacement in a read-only namespace
without network access, a home directory or a mounted project.

```sh
python3 -B scripts/test-sdk-controls.py --sdk "$sdk"
```

The [controls](../proof/sdk-controls.rs) exercise request preservation,
policy boundaries, incomplete requests and exact header deletions. The sink
also rejects the first and second edit to check for partial success. Add
matching cases when adding a revision. Any missing case or isolation failure
stops the check. Each passing line identifies the advisory, source SHA-256
and unsigned ELF SHA-256. Compare both digests with the producer's record.
The same source can produce different executable code under different
compiler settings. Never transfer proof or coverage between binaries.

### Build a single project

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

### Check the Cargo workspace offline

Use the pinned toolchain to inspect the dependency graph and type-check the
library for either HTTP/1 or HTTP/3. This example uses the project above.

```sh
(
  set -e
  cd "$work/single/CVE-2025-24813"
  cargo metadata --offline --format-version 1
  cargo check --offline --release --lib
)
```

The MIT-licensed patch is the only workspace member. Cargo resolves
`eden_gateway_remediation` from the bundled `eden-epatch-sdk` in `sdk/`.
That directory keeps its own workspace and Apache-2.0 license. The outer
workspace excludes it to avoid treating both manifests as roots.

Cargo writes a local `Cargo.lock` and build cache. These checks do not
produce `patches/patch.bin`. For unsigned executable checks, use `--compile`
above. The measured release producer must still supply the
[Runtime inputs](#complete-a-runtime-package) for the exact executable.
All guard holds remain in effect.

## Read an advisory

Open the advisory's README in the [catalogue](../cve/README.md) and follow
**Patch inputs and recorded results**. Each adapter has two generated inputs
under `epatch/`.

| File | Use |
| --- | --- |
| `candidate.json` | Check version, migration status, SDK pins, ABI, capabilities and both Rust source digests. `source_sha256` covers the prepared source. |
| `epatch.toml.in` | Start the schema 1 Runtime manifest with that advisory's summary, module, profile, native ABI and source identity. |

The original `patch.toml`, deployment example and any historical rebuild
instructions refer to earlier bytes. The per-advisory proof links and latency
figures also describe those earlier tests. A client clock includes the network
hop. Gateway measurements and individual module evaluations measure different
parts of the request. Keep their units, sample counts and test conditions
together. None of those figures supplies a Criterion report for a new build.

## Complete a Runtime package

The preparer copies both inputs into the new project and writes a standalone
README from the advisory title and summary. Use the release producer's actual
`patches/patch.bin`. Keep the following release-specific values out of the
public templates.

- The approved publisher supplies `namespace`, `publisher`, `visibility`, applicable
  `tenant_id`, consenting `researchers`, `license`, `affected_component`,
  `affected_versions`, `runtime_requirement` and `limitations`. Check the advisory
  and release status before selecting versions. Lab fixture versions describe
  the experiment only.
- The native producer supplies the remaining `compatibility.native_manifest`
  fields including the binary `sha256`, `toolchain`, `build_profile_sha256`,
  `reclamation` and `engine_headroom_bytes`. Check its source, target, ABI and
  mask against the prepared project. Use the producer's reviewed policy.
- Authored HTTP/1 needs the measured `safety_descriptor_sha256` in that
  declaration and the independent `remediation.patch_contract` with
  `patch_api_version` set to `1.0.0` and `patch_contract_sha256` set to the
  approved digest. Its `remediation.policy.sha256` binds the typed native
  declaration. The public compiler alone cannot attest the safety descriptor.
- These HTTP/3 v1 candidates need a closed producer 1 build with toolchain
  `1.93`. Their `remediation.policy.sha256` binds the ELF. Never label the
  nightly SDK compatibility build as that producer.

Check the [source and Runtime notices](epatch-standard.md#packaging-notices)
before signing. Preserve the SDK's license when preparing the source archive.

In a private release workspace, put the additional metadata in a reviewed
TOML fragment. Use root keys and dotted keys such as
`compatibility.native_manifest.sha256` before any new table headers. Omit
CLI-generated sizes and hashes. The template already supplies the immutable
source fields. Duplicate definitions fail TOML parsing.

With `project` pointing to the prepared advisory directory and
`release_fields` pointing to that fragment, use a new manifest and output
path. The CLI validates the completed project and writes the Runtime TAR.

```sh
(
  set -eC
  cat "$project/epatch.toml.in" "$release_fields" > "$project/epatch.toml"
  eden patch build "$project" --architecture linux-amd64 --output "$work/runtime.tar"
)
```

Never place credentials, signing keys or approval codes in either file.
For a proof-backed release follow the [four-member bundle standard](epatch-standard.md).
An eligible publisher can instead submit a signed Runtime package without
Lean. That path has no signed `.epatch` download.

## Refresh the public layouts

The opening paragraph of each advisory README holds the editable description.
Use a single plain-text line followed by a blank line, then the link
`[Patch inputs and recorded results](http-request-filter/README.md)`.
Keep custom notes outside the adapter README's `sdk-catalogue` markers.
Edit measurements at their source in the case study or receipt.

For a new entry or changed source, generate the proposed index first.
Keep the temporary CSV outside the checkout. Review the diff. A difference
returns status 1 from `diff`. Stop if generation fails, the file is empty
or any unrelated row changes.

```sh
work=$(mktemp -d) &&
python3 -B scripts/prepare-sdk-catalogue.py --emit-index > "$work/proposed.csv" &&
diff -u proof/sdk-catalogue.csv "$work/proposed.csv"
```

Only after successful generation and review, replace the index in the same
shell. Skip this step for a summary-only change with an unchanged index.

```sh
test -s "$work/proposed.csv" && cp "$work/proposed.csv" proof/sdk-catalogue.csv
```

Now refresh the package pages, templates, candidate files and marked sections.
Review the changes and run the [base-aware check](patch-readiness.md#before-a-pull-request)
against your PR target.

```sh
python3 -B scripts/prepare-sdk-catalogue.py --write-layouts &&
git diff --stat &&
python3 -B scripts/check-patches.py --base "$(git merge-base HEAD origin/main)"
```

## Review and handoff

The generated `candidate.json` records SDK inputs. The [template generator](../scripts/catalogue_layouts.py)
selects the native manifest for each profile. These fields describe different
interfaces. Preserve all three values when packaging a candidate.

| Profile | Beta package schema | Native manifest | ABI revision |
| --- | --- | --- | --- |
| HTTP/1 (`native-http-proof-v1`) | 1 | 3 | 1 |
| HTTP/3 (`http3-native-incremental-v1`) | 1 | 1 | 1 |

Original fixtures remain pinned to 1.0.0. Their initial
SDK candidates propose 1.0.1. The nine [source revisions](../proof/sdk-revisions.json)
propose 1.0.2. Check the proposed version against the live Registry
before releasing.

Keep the original release, proof and inspection records bound to their
original bytes. Review the advisory-specific behavior on the new artifact
and collect fresh evidence for any qualification claim. Resolve each hold
before publishing the affected advisory. The twelve unlisted entries need
individual intake. The build generates no publisher assertion, signed
manifest, proof, runtime receipt or Registry version ID.

Follow the [maintainer handoff](../CONTRIBUTING.md#maintainer-handoff) and
[signed release process](sphinx-epatch.md#current-proof-backed-release-with-cli-2226) when the compatible CLI and
Registry are available. Keep build outputs outside Git. Record a version
only after the Registry accepts it and the downloaded bytes match.
