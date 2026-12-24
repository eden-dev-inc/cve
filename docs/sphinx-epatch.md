# Publish a signed .epatch with the Eden CLI

For current HTTP/1 authoring, use the [CLI project kit](../projects/README.md).
The [offline producer](sdk-catalogue.md) shares its protocol SDK. A new build
requires independent release admission for those exact inputs.

## Prepare a proof-backed release

Use the [current CLI](../projects/README.md#check-your-tools) with the [pinned protocol SDK](sdk-catalogue.md)
and a producer qualified for the exact Runtime profile. Use the version in the patch manifest. Confirm that its name, version and publisher are available before
selecting a release. The catalogue provides no signed inputs or current Lean
registrations. Stop if proof, independent replay, admission or review is missing.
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

## Preview an HTTP/1 upload

Use a publisher account with permission to release these exact files.
Check the organization, package name, full commit URL, targets and audience.
This example uses Bash to keep the arguments identical for both steps.
For ordinary HTTP/1, use the proof public key when verifying the bundle
above and downloading it below. During upload, the CLI checks the Contract
digest and bundle contents. The Registry verifies both signatures against
its authorized signer.

```bash
upload=(runtime.tar --package "$PACKAGE_NAME" --public
  --targets targets.json --source-commit "$SOURCE_COMMIT_URL"
  --publisher-source publisher-source.tar --publisher-statement publisher-statement.json
  --proof proof.json --build-inputs prepared/build-inputs.tar --bundle-signature bundle.json
  --contract-sha256 "$PATCH_CONTRACT_SHA256")
eden patch publish "${upload[@]}" --dry-run
```

Check for `patch_publish_dry_run`, `published: false` and the expected digests.
A preview makes no Registry request. Once approved for public release, check
your identity and submit from the same shell.

```bash
eden patch whoami --public
```

If the publisher and organization match, run the following command once.

```bash
eden patch publish "${upload[@]}"
```

## Verify the registered bytes

Set `VERSION_ID` to the immutable release UUID from the receipt.
Use new output paths in your private working directory.

```sh
eden patch pull "$VERSION_ID" --output downloaded.tar
cmp runtime.tar downloaded.tar
eden patch pull "$VERSION_ID" --bundle --proof-public-key trusted-proof-key.der \
  --contract-sha256 "$PATCH_CONTRACT_SHA256" --output downloaded.epatch
cmp release.epatch downloaded.epatch
```

Both comparisons must finish successfully. Stop on any failure.
Record only the matching result in the
[publication ledger](epatch-migration.csv).
