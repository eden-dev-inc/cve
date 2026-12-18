# Publish a signed .epatch with the Eden CLI

## Current proof-backed release with CLI 2.22.6

Begin with the [unsigned catalogue project](sdk-catalogue.md) and its
[reviewed Runtime manifest](sdk-catalogue.md#complete-a-runtime-package).
Check the advisory's status, release coordinates, permitted redistribution,
architecture and target records. Keep the provider's original qualified
`runtime.tar`, signed `proof.json` and matching replay inputs unchanged.
The [bundle standard](epatch-standard.md) covers the four archive members,
optional Criterion inputs and the separate signed-only publication path.

For ordinary Linux amd64 HTTP/1, work in a private release directory.
Obtain the signed Patch Contract, its independent digest
`PATCH_CONTRACT_SHA256` and the proof authority's trusted ML-DSA-65 public key
in SPKI DER form. For HTTP/3, select the [matching profile, Contract and
worker digest](epatch-standard.md#verification) throughout the workflow.
The catalogue's HTTP/3 compatibility build alone cannot supply these inputs.

Prepare the replay inputs and statement in a fresh directory.

```sh
eden patch bundle prepare runtime.tar --proof proof.json \
  --build-inputs ./build-inputs --contract-sha256 "$PATCH_CONTRACT_SHA256" \
  --output ./prepared
```

Have the proof authority review and sign the exact
`prepared/bundle-statement.json`. Keep the returned raw ML-DSA-65 signature
in `bundle.sig`. The DER file below contains the trusted public key.

```sh
eden patch bundle seal --statement prepared/bundle-statement.json \
  --signature bundle.sig --proof-public-key trusted-proof-key.der \
  --contract-sha256 "$PATCH_CONTRACT_SHA256" --output bundle.json
eden patch bundle pack runtime.tar --proof proof.json \
  --build-inputs prepared/build-inputs.tar --bundle-signature bundle.json \
  --proof-public-key trusted-proof-key.der \
  --contract-sha256 "$PATCH_CONTRACT_SHA256" --output release.epatch
eden patch bundle verify release.epatch --proof-public-key trusted-proof-key.der \
  --contract-sha256 "$PATCH_CONTRACT_SHA256"
```

Complete the [independent replay](../skills/eden-patch-offline/SKILL.md)
and review before publication. Separately, the authorized publisher uses
`eden patch sign` with the enrolled publisher key, exact Runtime and source
TARs and full source commit URL. Preserve the resulting detached statement.
Keep the publisher key under its owner's control.

For an authorized public release through an interactive publisher session,
verify the selected identity, package name, full commit URL and audience.
Only then run the registration command.

```sh
eden patch publish runtime.tar --package "$PACKAGE_NAME" --public \
  --targets targets.json --source-commit "$SOURCE_COMMIT_URL" \
  --publisher-source publisher-source.tar --publisher-statement publisher-statement.json \
  --proof proof.json --build-inputs prepared/build-inputs.tar --bundle-signature bundle.json \
  --proof-public-key trusted-proof-key.der --contract-sha256 "$PATCH_CONTRACT_SHA256"
```

Use the immutable version ID from the receipt for `eden patch pull` and
`eden patch pull --bundle`. Verify each download using the same trust inputs
and compare the bytes against the original Runtime and signed bundle
respectively. Record only the matching result in the
[publication ledger](epatch-migration.csv).

## Historical walkthrough for CLI 2.10.6

The remaining examples document Sphinx 0.10.2, including its legacy proof
key format. Keep these commands and pins with the original release. Use
the current procedure above for CLI 2.22.6.

### 1. Select a patch and pin the release contract

The [catalogue Lean proofs](../proof/README.md) explain how to replay the
source-level theorems before assembling release inputs.
The [Tomcat Proof V1 inputs](../cve/CVE-2025-24813/http-request-filter/epatch/README.md)
rebuild the exact defensive ELF from the public SDK.

For Sphinx 0.10.2, pin the signed Eden CLI 2.10.6 release and its matching
signed Patch Contract when qualifying a new catalogue bundle. Keep Patch API
1.0.0 and the Native HTTP Proof V1 profile.
These examples use that legacy proof key format. For another release, use its
matched signed CLI, Patch Contract and proof verifier key.

Use the CLI and public SDK to compile an SDK project. For a new project,
`eden patch init ./my-patch` initializes the pinned SDK and a starter.

```sh
eden patch build ./my-patch --compile
```

This produces an unsigned ELF using the SDK producer's source path, crate
name and symbol settings. Rebuild an existing pinned catalogue artifact
with [`proof/check-abi.sh`](../proof/check-abi.sh) and its
[recorded pins](../proof/abi-candidates.json). Use the exact ELF bound by
the signed proof and Runtime TAR for release.

Choose an advisory from the [migration inventory](epatch-migration.csv). Each
row identifies the original source directory by Git commit and tree SHA. Record
the new release source commit separately after reviewing the migrated package.
Identify the exact software and advisory records for `targets.json`.

Run `python3 scripts/check-epatch-inventory.py --source-manifest` to get the
pinned `Cargo.toml`, `patch.toml`, and `src/lib.rs` Git blob IDs for every
advisory. The manifest identifies the original authoring inputs and retains
each ledger status. SDK, proof and release identities come from the signed
qualification described below.

Obtain the canonical Runtime TAR and signed `proof.json` from the authorized
proof issuer for the exact V1 ABI, ELF and Patch Contract. The compile
command produces an ELF. The issuer must still check its proof and sign the
release evidence. For Sphinx 0.10.0 and 0.10.2, select Patch API 1.0.0 and
HTTP/1.1. Pin the signed Patch Contract, CLI and replay kit for the intended
release and use the build-input layout for the proof profile.

- The fixed Tomcat profile uses the approved source closure, Lean solution
  export, `proof/abi-sdk-v1.sha256` and build files. The signed member
  inventory covers the raw `proof/solution-leanexport-v3.1.0.ndjson` or the
  compressed pair `proof/solution-leanexport-v3.1.0.ndjson.gz` and
  `proof/solution-leanexport-v3.1.0.gzip.json`. The SDK pin contains exactly
  64 lowercase hexadecimal characters followed by one line feed.
- The authored HTTP/1.1 profile takes a canonical `build-inputs.tar` with
  exactly one file, `proof/authored-http1.frame`. Use the receiving verifier's
  exact framed Rust source and paired native and I/O proof terms. Keep the
  approved publisher source archive and its statement as detached attachments.

The Runtime manifest, proof and bundle statement must agree on the release
version and `org/<organization UUID>` namespace. For this public catalogue the
qualified manifest sets `visibility` to `public` and `tenant_id` to null.
The CLI's `--public` flag confirms that audience at publication.

Obtain the expected signed Patch Contract digest
(`EDEN_PATCH_CONTRACT_SHA256`), the P-256 proof public key in SPKI DER
format, and the independently approved trust configuration for the exact
package. For fixed-profile proof-only replay, use the approved recipe,
toolchain and theorem reference supplied with the release.

Use `eden patch bundle provision` on Ubuntu 24.04 x86-64 when the release
supplies a schema 1 proof-toolchain descriptor and a signed provisioning plan.
The namespace-based worker requires unprivileged user and network namespaces.
Set `EDEN_RELEASE_URL` to the immutable release directory. Resolve the trust
configuration's tool paths to the authenticated files installed under
`replay-tools`. [CLI release notes](https://eden.dev/changelog/cli)

```sh
curl -fsSL https://eden.dev/eden/install.sh | sh
eden --version
eden patch bundle provision --release "$EDEN_RELEASE_URL" \
  --contract-sha256 "$EDEN_PATCH_CONTRACT_SHA256" --output replay-tools
```

With a signed provisioning plan, `--release` also accepts a local copy of the
release metadata and its pinned assets.

For an authored HTTP/1.1 package with Sphinx 0.10.2's schema 2 proof-toolchain
descriptor, use the local proof supervisor provisioned by the operator and the
matching schema 4 replay trust file. That file selects the signed Contract,
the verified supervisor socket, and the effective policy. CLI 2.10.6 uses this
configuration for authored replay. Its `patch bundle provision` command
supports schema 1 descriptors and refuses the supervisor descriptor. Local
replay uses the selected proof kit and needs no Registry login or running
Eden Service.

### 2. Assemble and replay signed inputs locally

Use the exact `build-inputs.tar` and signed `bundle.json` supplied by the
proof authority. If you received a build-input directory, use the CLI to
prepare the TAR and send the resulting canonical statement to the approved
proof signer. If the signer returns a detached DER signature, seal it with
the trusted public key.

```sh
eden patch bundle prepare runtime.tar \
  --proof proof.json --build-inputs build-inputs \
  --contract-sha256 "$EDEN_PATCH_CONTRACT_SHA256" --output epatch-inputs
eden patch bundle seal --statement epatch-inputs/bundle-statement.json \
  --signature bundle-signature.der --proof-public-key proof-public-key.der \
  --contract-sha256 "$EDEN_PATCH_CONTRACT_SHA256" --output bundle.json
```

Use the supplied or prepared TAR at `epatch-inputs/build-inputs.tar`.
Pack the exact inputs as `release.epatch` and replay it offline. Use new paths
for the generated outputs, including the preparation and verification
directories.

```sh
eden patch bundle pack runtime.tar --proof proof.json \
  --build-inputs epatch-inputs/build-inputs.tar --bundle-signature bundle.json \
  --contract-sha256 "$EDEN_PATCH_CONTRACT_SHA256" \
  --proof-public-key proof-public-key.der --output release.epatch
eden patch bundle replay release.epatch \
  --proof-public-key proof-public-key.der \
  --contract-sha256 "$EDEN_PATCH_CONTRACT_SHA256" \
  --trust replay-kit/trust.json --output verified-local
```

Offline bundle replay checks the authorized theorem and rebuilds the exact
ELF. The proof covers the patch's stated behavior within its declared ABI and
model.

#### Test behavior with the standalone emulator

Use the Eden CLI emulator for local behavior tests of compatible HTTP/1.1
packages. Supply the exact signed `.epatch`, a matching local capture, and
the trust file for the independently approved replay reference and exact
Patch Contract. For authored HTTP/1.1 with Sphinx 0.10.2, use the matching
CLI 2.10.6 and the operator's supervised replay kit. Use proof-only replay
for the fixed Tomcat profile.

```sh
eden sphinx --emulator --bundle release.epatch capture.http \
  --proof-public-key proof-public-key.der \
  --contract-sha256 "$EDEN_PATCH_CONTRACT_SHA256" \
  --trust emulator-kit/trust.json --output verified-capture
```

The capture stays on the machine. Use a new output directory. The receipt
at `verified-capture/receipt.json` records proof and ABI results and the
observed decisions for that capture.

#### Run the catalogue in batches

Put `runtime.tar`, `proof.json`, `build-inputs.tar` and `bundle.json` under
`signed-inputs/<ADVISORY>/`.
Provision the independent verifier configuration at
`replay-trust/<ADVISORY>/trust.json`. Relative tool paths in a trust file
are relative to that file, so keep the verifier configuration beside its
approved tool and policy files. Use a separate run for each Contract and
proof-authority key.

```sh
python3 scripts/pack-epatch-catalogue.py --inputs signed-inputs --output packages \
  --proof-public-key proof-public-key.der \
  --contract-sha256 "$EDEN_PATCH_CONTRACT_SHA256" \
  --replay-trust-dir replay-trust --advisory CVE-2025-24813
```

Repeat `--advisory` for a reviewed group, or omit it to attempt every
catalogue entry. Omit `--replay-trust-dir` for signature-checked packing
alone. The script checks each signed Runtime advisory against the inventory,
preserves identical packages on reruns and refuses different bytes at an
existing path. Each replay run creates a new receipt directory. The JSON
report records missing or refused inputs, verified package digests, receipt
locations and replay times. A nonzero exit indicates at least one entry
needs attention. Successful local replay leaves the inventory unchanged.

#### Record catalogue qualification before publication

For the catalogue's `qualified` state, verify each signed release offline:
the bundle replay under the independently approved trust configuration
checks the authorized theorem and rebuilds the exact ELF with no running
Sphinx instance. Record that replay receipt digest in
`runtime_activation_receipt_sha256`. Capture the exact release source,
package and namespace, Patch API, Patch Contract, Sphinx version, image
digest and transport in the inventory, with the digests of the Runtime TAR,
ELF, proof, build inputs, SDK, `.epatch` and replay receipt. The Registry
fields are filled in after publication.

Installed activation remains available as optional behavioral evidence:
import the verified Runtime TAR on the intended pinned Sphinx release
image, record operator approval, activate it on a compatible route, and
record the activation receipt and image identity in the qualification
note. Publication of a qualified row is not gated on installed
activation.

### 3. Publish as Eden Development Inc.

Use the CLI version pinned by the release. Check that the Registry accepts
the signed Patch Contract and proof profile before publishing. In CLI 2.10.6,
the multipart upload check applies the legacy archive layout above 2 MiB.
An authored build-input TAR above that size can pass local packing and fail
publication. Keep the verified package and its exact proof bytes for a
publisher path that supports the authored upload size.

Approve the terminal in your browser and select **Eden Development Inc.**
Confirm the expected organization UUID and namespace. You can reuse this
browser-approved session for additional qualified releases while it is active.
Use the enrolled Ed25519 publisher key UUID and an owner-only local key file.

```sh
eden patch login
eden patch whoami --public
```

Set `SOURCE_COMMIT_URL` to the full GitHub commit URL for the exact
redistributable patch source. Set `PACKAGE_NAME` to the Runtime manifest's
name. Use the approved public archive as `publisher-source.tar` and bind it
to the Runtime and commit in the detached publisher statement. For the fixed
Tomcat profile, the archive digest and commit must also match
`proof/source-closure.json` in the build inputs. Create the detached publisher
statement with the CLI if a matching statement was not supplied.

```sh
eden patch sign runtime.tar --source publisher-source.tar \
  --key-id "$PUBLISHER_KEY_ID" --key "$PUBLISHER_KEY_FILE" \
  --source-commit "$SOURCE_COMMIT_URL" --output publisher-statement.json
eden patch publish runtime.tar --package "$PACKAGE_NAME" --public \
  --targets targets.json --source-commit "$SOURCE_COMMIT_URL" \
  --contract-sha256 "$EDEN_PATCH_CONTRACT_SHA256" \
  --proof proof.json --build-inputs epatch-inputs/build-inputs.tar \
  --bundle-signature bundle.json --publisher-statement publisher-statement.json \
  --publisher-source publisher-source.tar
```

For an interrupted upload, look up the exact publisher, package and version.
An existing release with the matching digest can proceed to readback. If the
release is absent, retry with the same inputs and arguments. Stop on a digest
conflict. Changed package bytes or source require a new version and matching
qualification.

To use the script for a reviewed public batch, add `targets.json`,
`publisher-statement.json` and `publisher-source.tar` to each signed-input
directory and verify each selected inventory row is `qualified`. Review the
source and coverage files and complete browser approval for Eden Development Inc.

```sh
python3 scripts/pack-epatch-catalogue.py --inputs signed-inputs --output packages \
  --proof-public-key proof-public-key.der \
  --contract-sha256 "$EDEN_PATCH_CONTRACT_SHA256" \
  --replay-trust-dir replay-trust --publish --advisory CVE-2025-24813
```

Repeat `--advisory` for each approved release. The script publishes
sequentially, stops on the first refusal, and keeps each upload response
before reading back its immutable version.
After an interruption, retry with the same inputs and options. Check a saved
upload response before deciding whether any earlier advisory needs another
attempt.

The catalogue finalizer's `--publish` mode requires qualification already
recorded in the inventory. It checks release pins during local verification
and binds one upload to the exact CSV row the packer uses. Use `--dry-run` by
itself for local verification without publication. The finalizer reports
findings separately and preserves recorded qualification and blocked reasons.
Record any independently verified installed activation as described above.

The finalizer reserves an attempt record in the publisher checkout's shared
Git directory before upload. It reports that receipt's path and stops after
the first upload needing independent organization receipt verification. Apply
the inventory update only after the verification below. Existing attempt
records prevent a second upload, even when a previous process was interrupted.
Use the same publisher checkout and retain its receipt. Reconcile the exact
Registry version and saved response before clearing a genuinely absent attempt.

### 4. Verify the Registry copy and record the release

Set `REGISTRY_VERSION_UUID` to `release.version_id` in the publication response.
Pull the signed bundle by its immutable UUID, compare it to the original,
then replay the downloaded bytes using the appropriate standalone verifier.
The batch publication command does these steps and records the elapsed time.

```sh
eden patch pull "$REGISTRY_VERSION_UUID" --bundle \
  --proof-public-key proof-public-key.der \
  --contract-sha256 "$EDEN_PATCH_CONTRACT_SHA256" \
  --output registry.epatch
cmp release.epatch registry.epatch
eden patch bundle replay registry.epatch \
  --proof-public-key proof-public-key.der \
  --contract-sha256 "$EDEN_PATCH_CONTRACT_SHA256" \
  --trust replay-kit/trust.json --output verified-registry
```

Check the publication response's organization attribution and countersignature
separately from the CLI replay receipt. Resolve the countersignature's
`key_id` against the independently trusted P-256 organization key. Verify
the DER ECDSA signature over the SHA-256 of its canonical JSON statement.
Compare its release identity and digests against the original Runtime TAR
and the detached publisher statement and source archive. Add the Registry
version UUID, publication receipt digest and `verified-registry/receipt.json`
digest to the qualified inventory row. Set the row to
`published` after verifying the organization receipt and completing the exact
Registry readback and replay.

Use `blocked` for a known missing input and record it in the qualification
note. If the supported proof profile cannot express the existing guard's
input observations or effects, record that compatibility gap. Use `pending`
while release qualification is open. Keep provisional release details in the
qualification note or review receipts. Fill the release columns when marking an
entry `qualified`.

Run `python3 scripts/check-epatch-inventory.py` from the repository root. It
compares advisory source identities with the pinned Git tree, checks release
fields and their formats, and enforces unique package coordinates and Registry
version UUIDs. Verify signed receipts independently during release.
