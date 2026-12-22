# Publish a signed .epatch with the Eden CLI

For current HTTP/1 authoring, use the [CLI project kit](../projects/README.md).
The [offline producer](sdk-catalogue.md) shares its protocol SDK. A new build
requires independent release admission for those exact inputs.

## Prepare a proof-backed release

Use the Eden CLI 2.38.2 preview with the [pinned protocol SDK](sdk-catalogue.md)
and a producer qualified for the exact Runtime profile. A new patch starts at
`0.1.0`. Confirm that its name, version and publisher are available before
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

For an authorized public release through an interactive publisher session,
verify the selected identity, package name, full commit URL and audience.
Rehearse with `--dry-run` first. Registration requires explicit publication authorization.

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
