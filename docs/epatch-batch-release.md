# Release the CVE catalogue in Tier 1 batches

Run the batch from a clean checkout of the reviewed catalogue revision on Linux.
Use the [signed package workflow](sphinx-epatch.md) for the exact CLI, Patch
Contract, proof key and offline replay dependencies of each release profile.
Tier 1 verifies the proof and exact artifact with offline CLI replay. Installed
activation belongs to Tier 2. Each group requires explicit approval.

## Check coverage first

Run `python3 -B scripts/check-patches.py --json` for a [read-only report](patch-readiness.md)
covering all current SDK projects. The planner below works only on the 300 ledger entries.
The other 12 require separate intake. No current module has a reviewed Lean
binding. A plan alone cannot authorize a release.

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
