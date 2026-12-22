---
name: eden-patch-publish
description: Choose a Registry publication path, check signed release inputs and reconcile the returned version using the Eden CLI.
---

# Prepare a Registry release

For an isolated project on CLI 2.38.2, [test and release locally](../../projects/README.md#optional-private-packaging).
Keep the Runtime and source archives together. Review the signed inputs with
`eden patch publish --dry-run` and the same publisher options you plan
to use. A dry run grants no release authority and creates no Registry version.
Stop on a withdrawn module, unresolved hold or unverified publisher.

## Native release inputs

New patches start at `0.1.0`. Confirm name and version availability first.
For new [offline builds](../eden-patch-offline/SKILL.md), require a release
producer qualified against the exact protocol SDK and profile. Resolve the
advisory's recorded holds before release. Review the exact public source
revision, redistribution rights, scope, limitations, attribution and targets.

For a catalogue release, run `python3 -B scripts/check-patches.py --advisory <ID>`
from the repository root. Check [the intake status](../../docs/patch-readiness.md#read-the-result)
and choose an eligible path before signing. Keep unlisted entries out of the
ledger batch. Reconcile an interrupted upload before retrying.

Read `guard_hold` in `epatch/candidate.json` before requesting a signature.
Stop on an outstanding hold. Verify the current
`source_sha256` and verify the exact binary under the intended producer.
Release admission requires evidence bound to the current SDK inputs and artifact.

## Package the Runtime

Use the [manifest guide](../../docs/epatch-standard.md#from-source-to-release)
to complete `epatch.toml` from reviewed producer and publisher data.
Include the exact README and `patches/patch.bin` in the project.

```sh
eden patch build ./my-package --output runtime.tar
```

Keep the resulting TAR unchanged. A publisher signs its digest with the
exact source attachment and source commit. Use the approved enrolled key
and authorized publisher context. An interactive publisher can check the
selected identity with `eden patch whoami` after `eden patch login`. Keep
approval codes, signing material and session files private.

## Choose the publication path

- For verified proof, use the matching signed proof, reviewed build inputs
  and proof authority signature with `eden patch bundle prepare`, `seal`,
  `pack` and `verify`. Follow the [release procedure](../../docs/sphinx-epatch.md)
  for the exact arguments, signer separation and independent replay. Attach
  optional [Criterion results](../../docs/epatch-standard.md#optional-criterion-measurements)
  during preparation.
- Where the publisher and profile permit proof later, use
  `eden patch publish` with `--defer-proof`. Retain the submission ID and
  supply it with `--pending-upload` when completing that exact submission.
- Eligible publishers choosing a final release without Lean use
  `--without-lean`. This is an immutable signed Runtime release. Only
  verified proof releases have a downloadable proof bundle. Independent
  researchers and research organizations require verified proof.

Use `eden patch publish --help` for required target, visibility, source
and publisher options. Obtain explicit authorization before publishing.

## Reconcile the receipt

Record the immutable version ID only after successful registration.
Compare the Registry archive to the original Runtime bytes. For a signed
bundle, also verify the download against the trusted key and Contract and
compare it to the local bundle. Preserve the evidence for the
[maintainer handoff](../../CONTRIBUTING.md#maintainer-handoff). A submission
ID, local build or prior patch version cannot stand in for that receipt.
