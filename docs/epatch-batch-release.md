# Release the CVE catalogue

Run the batch from a clean checkout of the reviewed catalogue revision on Linux.
Use the [signed package workflow](sphinx-epatch.md) for the exact CLI, Patch
Contract, proof key and offline replay dependencies of each release profile.
Tier 1 verifies the proof and exact artifact with offline CLI replay. Installed
activation belongs to Tier 2. Each group requires explicit approval.

For an eligible public organization release signed without Lean, use
[signed Runtime recovery](#recover-a-signed-runtime-without-lean). The proof
batch command cannot submit these releases or assign them a tier.

## Check coverage first

Run `python3 -B scripts/check-patches.py --json` for a [read-only report](patch-readiness.md)
covering all current SDK projects. `--all` selects the original 300 migration
entries. Select a [supplemental entry](epatch-supplement.csv) explicitly.

```sh
python3 -B scripts/check-epatch-inventory.py
python3 -B scripts/finalize-epatch-catalogue.py --advisory CVE-2026-102265 --plan
```

To inspect the reviewed inputs, run
`python3 -B scripts/check-epatch-inventory.py --source-manifest`.
Read `source_commit` on the individual advisory in
`supplemental.advisories` to find its first reviewed source. The top-level
`supplemental.source_commit` and `--supplemental-commit` still identify the
first addition. Keep each commit in `supplemental.snapshots` available in
your checkout. The checker reads Git objects locally.

For example, inspect a new entry with
`python3 -B scripts/finalize-epatch-catalogue.py --plan --advisory CVE-2026-160657`.
A pending entry lists the required files and produces no release group.

For each supplemental entry, `project_tree` is the Git tree ID of the reviewed
CLI project, or an empty string for a standalone source. The CSV keeps the
original intake pin even when a reviewed project update changes the tree.

Expect `inventory` to be `supplemental` and PyJWT to report
`awaiting_qualification` with no release group. Stop there while pending.
These rows support planning and [signed Runtime recovery](#recover-a-signed-runtime-without-lean)
after independent qualification. The proof batch excludes them. The
[1533 HTTP/1 source models](../proof/README.md#lean-and-release-review)
do not change intake status or authorize a release.

For a reviewed binding, run
`python3 -B scripts/check-lean-proofs.py --advisory "$ADVISORY" --lean-bin "$LEAN_BIN" --json`.
After the axiom audit, fresh kernel checks and applicable decision examples pass,
stdout contains one object with `schema_version` 1, the selected `advisory` and
a positive integer `theorem_count`. Diagnostics go to stderr. A failed replay
writes no report. The batch checks the identity and count and records the SHA-256
of the complete stdout bytes. A proof report alone does not qualify a release.

## Plan the catalogue

```sh
python3 -B scripts/finalize-epatch-catalogue.py --all --plan \
  --signed-inputs "$SIGNED_INPUTS" --replay-trust-dir "$REPLAY_TRUST_DIR" \
  --report "$RELEASE_WORK/plan.json"
```

The optional input directories contain per-advisory files. The plan lists every
missing issuer file, publication attachment and replay trust file. It preserves
recorded holds and reports previously published rows and attempts to reconcile.
`ready_for_verification` only describes the recorded qualification and file
presence. Exact signatures, contents and digests are checked during finalization.
The plan executes no package builds, replay, authentication or uploads.

## Publish a qualified group

This path processes proof-backed releases only.

Use the reviewed pins for one profile at a time. Pass its exact Sphinx version
and image digest explicitly on every verification or publication command.
Run the regular credential-free
`--dry-run` for the selected advisory group before opening the scoped public CLI
publisher session. Keep the signer, trust files, source clearance and receipt
review outside the checkout. Make the machine running the independent metadata
read use its own authorized read-only session.

Supply `--receipt-trust` with a private JSON file containing `organization_id`,
`verifier_path`, `verifier_sha256`, `organization_public_key_path`, and
`organization_public_key_sha256`. Use the independently approved digests of the
Eden `verify-release.mjs` verifier and the organization's P-256 SPKI DER public
key. Paths relative to the trust file are supported. Use the approved Node runtime.

```sh
python3 -B scripts/finalize-epatch-catalogue.py --all --publish \
  --signed-inputs "$SIGNED_INPUTS" --replay-trust-dir "$REPLAY_TRUST_DIR" \
  --eden "$EDEN_CLI" --proof-public-key "$PROOF_PUBLIC_KEY" \
  --contract-sha256 "$PATCH_CONTRACT_SHA256" --patch-api-version "$PATCH_API_VERSION" \
  --sphinx-version "$SPHINX_VERSION" --sphinx-image-digest "$SPHINX_IMAGE_DIGEST" \
  --transport "$TRANSPORT" --sdk-archive "$SDK_ARCHIVE" --lean-bin "$LEAN_BIN" \
  --receipt-trust "$RECEIPT_TRUST" --registry-metadata-dir "$REGISTRY_METADATA_DIR" \
  --output "$NEW_OUTPUT_DIR" --report "$NEW_REPORT"
```

The selected profile skips rows with other pins or a different publisher.
Each advisory keeps its own approved source commit. Supply `--release-commit`
only when limiting the run to one source revision.
The upload retains its exact CLI response and byte-checked replay. The
independent reader saves the Registry version response for that immutable UUID
as `<UUID>.json` in `REGISTRY_METADATA_DIR`. It includes the version and signed
organization countersignature. Keep these responses and the original output
directories private until the reviewed ledger update is merged.

If that response has yet to arrive, the batch reports
`awaiting_organization_receipt_verification`. Resume from the same checkout with
the same release settings and a new output and report path. Keep the publisher's
shared Git directory and prior output on persistent storage. The journal lets
the finalizer check the existing upload without sending it again. A separate
clone lacks that journal. An unresolved write needs authoritative reconciliation
before another attempt.

Use `verified_ledger_updates` from the private report to review the exact row
and record the verified Registry fields in the inventory. The script leaves the
CSV untouched. `verified_publications` reports the number of confirmed results
in the invocation, including resumed verification. An all-blocked result can
exit successfully with a count of zero.

## Recover a signed Runtime without Lean

Use this offline check after a separately approved `eden patch publish`
with `--without-lean`, including when the publisher lost the response.
Confirm the exact public version UUID with the Registry first. Never
resubmit to find out whether a write succeeded. A pending submission ID,
a draft, an unqualified module or a test Registry result cannot be used.
Leave a conflicting journal in place for the original publisher to resolve.

### Before the upload

1. Check that the publisher can sign this exact public release with an
   enrolled, independently held organization key. Stop if managed approval
   or a verified proof is required. Never infer permission from missing files
   or the manifest's `research_org` field.
2. Use the [CLI packaging steps](../projects/README.md#optional-private-packaging)
   with the approved **public** organization manifest and reviewed target list.
   For a CVE row, include its exact advisory ID in `cve_ids` on **every**
   entry in `targets.json` before preview. The Registry accepts untagged
   targets, but the catalogue cannot reconcile them after upload. Confirm
   that the submitting researcher is credited in the manifest.
   Use the source URL of the full catalogue commit. Preview the approved
   public release with the same target, publisher and source arguments that
   will be used for publication. An interactive public preview additionally
   needs `--public`. Check `visibility` is `public`, `mode` is `without_lean`
   and `published` is false. Keep the approved SDK,
   release commit, image, ABI, installed activation receipt, module and
   archive digests. Check the original [license notices](epatch-standard.md#packaging-notices).
3. For the migration inventory, add the eight columns below to its first
   reviewed Runtime revision. The supplemental inventory already has them.
   Leave them empty on every other kind of row. Keep the reviewed module
   SHA-256, CLI project tree and SDK pins unchanged. The release commit must
   be available locally with matching inputs.
   Existing proof journal hashes remain valid. Never change a proof-backed
   attempt into this mode or clear a hold. This path accepts only an eligible
   local HTTP/1 project with the isolated profile. An editor also needs the
   exact reviewed source, entrypoint, ABI, capabilities and application scope.
   Preserve the declared mask through packaging, download and reconciliation.
   The [choice of action](../projects/README.md#choose-block-or-sanitize)
   belongs to the listener. A registration does not authorize a correction.

| Column | When to fill it |
| --- | --- |
| `release_mode` | At qualification, set `without_lean` explicitly |
| `coverage_sha256` | At qualification, use the normalized target digest from the exact CLI preview |
| `publisher_source_sha256` | At qualification, hash `dist/source.tar` |
| `publisher_public_key_sha256`, `organization_public_key_sha256` | At qualification, hash the independently approved publisher and organization public DER keys |
| `registry_version_metadata_sha256`, `registry_download_receipt_sha256`, `organization_countersignature_sha256` | Only after verification, copy all three from the proposed update |

Use `epatch_sha256` for `dist/release.epatch` and `runtime_archive_sha256` for
`dist/runtime.tar`. Leave `patch_contract_sha256`, `proof_sha256`,
`build_inputs_sha256`, `registry_publish_receipt_sha256` and
`registry_replay_receipt_sha256` empty for this mode. Keep the version
UUID empty until readback succeeds. The original ledger schema and required
proof fields still apply to the proof path.

Keep `release.epatch`, `source.tar` and `targets.json` in
`$SIGNED_INPUTS/$ADVISORY/`. Keep private material outside this checkout.
Run the [plan](#plan-the-catalogue) and have an independent reviewer confirm
the qualified row, eligibility and exact `inventory_row_sha256`.
`runtime_readback_required` indicates that a version must be checked.
It says nothing about whether upload succeeded.

Use the five [organization trust fields](#publish-a-qualified-group) and
the following additional fields in a separate private trust file. Never
derive trust from the response or from the package being checked.

| Field | Required value |
| --- | --- |
| `environment` | `production` for the independently authorized production Registry and keys |
| `authorization` | `organization_detached_without_lean` only for a release approved under that policy |
| `approved_row_sha256` | Independently confirmed digest of the exact qualified row |
| `publisher_key_id` | Enrolled publisher key UUID |
| `publisher_public_key_path`, `publisher_public_key_sha256` | Original ML-DSA-65 SPKI DER public key file and its digest |

### Confirm one version

Before publishing, confirm that an independent reader can retrieve both
the [Registry version record](https://eden.dev/docs/api/registry/version)
and the Runtime. The ledger needs both. `eden patch pull` checks the
archive against the Registry and prints a download receipt. That receipt
omits the full version record. `eden patch publish --verify-readback`
requires a generated workspace and cannot be used with this Runtime TAR.

After the Registry confirms the immutable version UUID, set `VERSION_ID`
to that UUID and `REGISTRY_METADATA_DIR` to a new private directory.
Keep the following three files together.

| File | Source |
| --- | --- |
| `$VERSION_ID.json` | Original HTTP 200 JSON body from `GET /api/v1/patch-registry/versions/{version_id}` |
| `$VERSION_ID.tar` | Runtime saved by the reader's CLI |
| `$VERSION_ID.pull.json` | Standard output from the same successful pull |

Use the reader's authorized [Registry API client](https://eden.dev/docs/api/registry)
with Download access and the selected tenant and organization. Replace
`{version_id}` with the same UUID. Save the entire response body without
headers, reformatting or extracting the inner `version` object. Check
`version.id` against `VERSION_ID`. The organization ID, submitter ID and
source commit in `provenance` must match the countersigned statement.
The submitter must appear in the signed manifest and as a verified
researcher in the Registry response.

Run the published CLI from the reader's approved hosted Registry session.
For a scoped CI reader, include both `--tenant` and `--organization` with
the authorized IDs. Keep credentials outside the evidence directory.

```sh
(
  umask 077
  set -C
  eden patch pull "${VERSION_ID:?}" --output "${REGISTRY_METADATA_DIR:?}/$VERSION_ID.tar" \
    > "$REGISTRY_METADATA_DIR/$VERSION_ID.pull.json"
)
```

If either read fails or the IDs differ, stop. Preserve the original files
and resolve the discrepancy before repeating a read. Never publish again
to recover missing evidence.

After a successful pull, run the offline command in the reviewed checkout
with the release commit and its files available locally. Use a verifier
and Node runtime that verify both the organization countersignature and
the original ML-DSA-65 publisher signature.

```sh
python3 -B scripts/finalize-epatch-catalogue.py --advisory "$ADVISORY" \
  --reconcile-runtime "$VERSION_ID" --signed-inputs "$SIGNED_INPUTS" \
  --receipt-trust "$RECEIPT_TRUST" --registry-metadata-dir "$REGISTRY_METADATA_DIR" \
  --report "$NEW_REPORT"
```

Expect `verified_publications` of one and `published_this_run` of zero.
Compare `expected_inventory_row_sha256` again before applying just the
proposed fields to that row in review. Keep the private evidence and the
existing journal. Refresh the [catalogue index and layouts](sdk-catalogue.md)
when the reviewed status changes. A mismatch stops recovery. Resolve it
with the original publisher and reader before retrying the offline check.

The Registry reports `proof_status` as `unsigned` and `lean_verification` as
`absent` for this release. Both signing keys are still verified. The check
compares the exact downloaded Runtime, source, module, approved targets
and version. It neither grants a tier nor verifies the reader's live session.
