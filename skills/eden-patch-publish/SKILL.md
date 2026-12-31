---
name: eden-patch-publish
description: Choose a Registry publication path, check signed release inputs and reconcile the returned version using the Eden CLI.
---

[Check your tools](../../projects/README.md#check-your-tools) and record `eden --version` before starting.
[Check the branch](../../projects/README.md#check-the-branch) for changed modules or decisions. A local pass alone cannot support a claim about deployment or publication.

# Prepare a Registry release

Preserve optional [model credits](../../docs/model-credits.md). If you wrote
or materially revised patch code, include your harness-confirmed public
model ID once before signing. Keep prior credits and honor opt-outs.
Skip private or unknown IDs and work limited to review or publication.
For [catalogue projects](../../projects/README.md#model-attribution), check
both archive READMEs against `generation_models` in `module.toml` before
signing. Verify the signed README matches. Never change signed bytes.

For [local tests](../eden-patch-quickstart/SKILL.md) and directory installs,
skip Registry setup. Publishing is a separate decision. Stop on a withdrawn
module, unresolved hold or unverified publisher. Review the exact source,
license, notices, application scope and [release intake](../../docs/patch-readiness.md).
Read `local.supplemental_review` in the [readiness report](../../docs/patch-readiness.md).
Stop when it has a value, even if the project's own cases pass.
Check name and version availability and obtain authorization before uploading.

For an HTTP/1 author project, run the [synthetic traffic check](../eden-patch-traffic/SKILL.md)
before signing. Investigate mismatches and document missing controls. Keep
the offline report separate from installed evidence and Registry receipts.

Compare the proposed `summary` and `limitations` with the project's
`epatch.example.toml`. Preserve unresolved warnings in both fields.
Check the first 320 characters of the summary in the preview. A pass-through
case alone cannot establish protection. Investigate any ordinary refusal
before recommending enforcement.

For a [reviewed editor](../../projects/README.md#choose-block-or-sanitize),
preserve the exact capability mask through the test, release, publisher
archive and Registry download. Verify both actions against the same module.
Stop if the installer, receiver or Registry lacks support. Never remove the
edit declaration to get an upload through. Installation chooses the action.

## Identify the publisher and software

Run `python3 -B scripts/check-patches.py --advisory "$ADVISORY"` from the
checkout with the advisory ID in `ADVISORY`. Read `intake`, `next_action`
and `local.target_listener` together. A listener pass with a disposable
publisher does not qualify the organization package. If the inputs
change, repeat the preview and obtain evidence for the exact new release.
Resolve any
[software review warning](../../docs/patch-readiness.md#read-the-result)
before declaring a target. Compare the current issuer record, vendor
versions and tested application. An emulator pass cannot establish the
product identity. Keep rejected identifiers out of the release.

The isolated HTTP/1 example targets a **private organization**. Use a current
organization owner with Sphinx access, verified GitHub identity and publishing
consent. The Registry must allow that publisher and audience to use a detached
local signature without Lean. If managed signing or proof is required, stop
and follow the [proof-backed process](#native-release-inputs).

Check `eden patch whoami --help`, `eden catalogue list --help`,
`eden patch key pin --help`, `eden patch publish --help` and
`eden patch pull --help` on your installed CLI. Use a
human Registry session without a Service context, named Registry or machine
credential. Set `SOFTWARE` to a product name, package key or software UUID.

```sh
eden patch login
eden patch whoami
eden catalogue list --query "$SOFTWARE"
```

Approve the intended organization in the browser with fresh MFA. Compare
`publisher.id` and `tenant_id` to the approved organization UUID. Expect
`publisher.kind` of `research_org` and `visibility` of `tenant_private`.
Use `namespace` and the submitting author’s `researcher_id` in the declaration.
The login’s `user_uuid` identifies the Licensing account. A manifest kind
alone cannot establish eligibility. If the session expired or the wrong
organization was selected, log in again and recheck the identity.

Review the vendor, ecosystem and package key in `software`. If needed,
pass `--offset` with `next_offset`. Use the matching entry’s `id` and
the reviewed affected versions in `targets.json` outside the project.
Ask the catalogue owner to register missing software. Never invent an ID.

```json
[{"software_id":"SOFTWARE_UUID","affected_versions":"AFFECTED_VERSIONS","cve_ids":["CVE-YYYY-NNNN"]}]
```

For a CVE package replace `CVE-YYYY-NNNN` with the exact advisory ID on
every target. Check the tags before preview and upload. An untagged target
prevents catalogue recovery even if the Registry accepts the package.

An authorized public release needs a separate audience decision. Use
`eden patch whoami --public`, check public visibility, omit `tenant_id`
and include `--public` on both preview and submission. Rebuild and sign
again after changing the declaration. Public distribution requires rights
to both archives. For a public catalogue release without Lean, confirm that
an independent reader can collect the [version record, Runtime and pull receipt](../../docs/epatch-batch-release.md#confirm-one-version)
before uploading.

## Check the publisher key

For an eligible signer, keep the ML-DSA-65 PKCS#8 DER key outside the
checkout in an owner-only regular file with mode `0600` and one link.
Set `KEY_FILE` to its path. For **new enrollment only**, run
`eden patch key enroll --key "$KEY_FILE"`. Add `--generate` only with an
unused path for a new key. Verify the publisher and fingerprint before
approving with MFA. Save the receipt privately.

For an enrolled key, match `organization_uuid` on the receipt to the selected
publisher. Set `KEY_ID` and `FINGERPRINT` from that same receipt’s `key_uuid`
and `fingerprint`. Recover the public pin offline.

```sh
eden patch key pin --key "$KEY_FILE" --key-id "$KEY_ID" --fingerprint "$FINGERPRINT"
```

Stop on a mismatch. The Registry checks current authority and UUID ownership.
Share only `publisher_pin` through an independent authenticated channel.
Set `PUBLISHER_PIN` to this value. The format is `UUID:SPKI`, with the
public SPKI in unpadded base64url. Keep the private key, session files
and approval codes out of Git, handoffs and logs.

## Preview the isolated release

Follow [private packaging](../../projects/README.md#optional-private-packaging)
to test, create and sign the exact Runtime and source archives. Use the same
`project`, `COMMIT_URL` and `STATEMENT`. Set `PACKAGE` to `name` from
`epatch.toml`. The following Bash example previews private distribution.
Use the reviewed `targets.json` from your private working directory.

```bash
upload=("$project/dist/runtime.tar" --package "$PACKAGE" --targets targets.json
  --source-commit "$COMMIT_URL" --publisher-source "$project/dist/source.tar"
  --publisher-statement "$STATEMENT" --without-lean)
eden patch publish "${upload[@]}" --dry-run
```

Check `published: false`, `mode: without_lean`, package, visibility, version,
source commit and target digest. Match `runtime_sha256` and `runtime_bytes`
to the released TAR. This offline preview makes no Registry request,
checks no account rights and reserves no version. **Stop here for a rehearsal.**

## Submit an approved private release

With explicit upload authorization, recheck `eden patch whoami`. Submit
the same inputs in the same Bash session, removing only `--dry-run`.

```bash
eden patch publish "${upload[@]}"
```

Stop on `MANAGED_PUBLISHER_APPROVAL_REQUIRED`. Do not retry an uncertain
upload until you reconcile the original submission. Confirm `release.sha256`,
the publisher, namespace and audience. Expect `release.lean_verification`
of `absent`. Use `release.version_id` as `VERSION_ID` with the same
authorized Registry. Choose an unused destination.

```sh
eden patch pull "$VERSION_ID" --output downloaded.tar &&
  cmp "$project/dist/runtime.tar" downloaded.tar
```

Verify `archive.version_id`, `archive.sha256` and `archive.size_bytes`
against the original release. Require a successful byte comparison.
[Installation](../../projects/README.md#distribute-through-the-registry)
requires separate Service authorization. End the Registry session with
`eden patch logout` when finished.

Give an authorized reader the Registry destination, package name and
version, confirmed version UUID, Runtime digest and byte count from the
matched preview. Share the publisher pin independently. The reader can
[download by UUID](../../projects/README.md#download-a-runtime-by-version)
without access to your project. Keep private packages within their audience.

Check discovery separately. Search for the package name and CVE tag,
then check each software target with that CVE. If the exact version is
available but a filter omits it, compare the target's software ID and
version bounds with the advisory. Keep unsupported ranges unresolved.
Never broaden the claim or upload again to make a search match.

## Native release inputs

Read the patch version from the manifest. Confirm name and version availability first.
For new [offline builds](../eden-patch-offline/SKILL.md), require a release
producer qualified against the exact protocol SDK and profile. Resolve the
advisory's recorded holds before release. Review the exact public source
revision, redistribution rights, scope, limitations, attribution and targets.

For a catalogue release, run `python3 -B scripts/check-patches.py --advisory <ID>`
from the repository root. Check [the intake status](../../docs/patch-readiness.md#read-the-result)
and choose an eligible path before signing. Keep unlisted entries out of the
ledger batch. Reconcile an interrupted upload before retrying.

`--all` selects the original migration inventory. For `inventory: supplemental`
run `python3 -B scripts/finalize-epatch-catalogue.py --advisory <ID> --plan`.
Use `python3 -B scripts/check-epatch-inventory.py --source-manifest` to
match the advisory's own `source_commit`, project tree, module and SDK.
Stop on `held`, `awaiting_qualification` or `needs_intake`. Only an independently
qualified signed Runtime can use [offline receipt recovery](../../docs/epatch-batch-release.md#recover-a-signed-runtime-without-lean).
Preserve the original journal and update only the matching inventory after review.

Read `guard_hold` in `epatch/candidate.json` before requesting a signature.
Stop on an outstanding hold. Verify the current
`source_sha256` and verify the exact binary under the intended producer.
Release admission requires evidence bound to the current SDK inputs and artifact.

## Package the native Runtime

Use the [manifest guide](../../docs/epatch-standard.md#from-source-to-release)
to complete `epatch.toml` from reviewed producer and publisher data.
Include the exact README and `patches/patch.bin` in the project. Verify
the complete MIT patch notice in each Eden-authored patch README and source
`LICENSE`. Keep [SDK and vendor notices](../../docs/epatch-standard.md#packaging-notices)
under their original terms.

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
  researcher and research-organization publishing require verified proof.
  The organization manifest field `research_org` alone does not decide
  which policy applies.

Use `eden patch publish --help` for required target, visibility, source
and publisher options. Obtain explicit authorization before publishing.

## Reconcile the receipt

Record the immutable version ID only after successful registration.
Compare the Registry archive to the original Runtime bytes. For a signed
bundle, also verify the download against the trusted key and Contract and
compare it to the local bundle. Preserve the evidence for the
[maintainer handoff](../../CONTRIBUTING.md#maintainer-handoff). A submission
ID, local build or prior patch version cannot stand in for that receipt.

For a qualified public catalogue entry explicitly marked `without_lean`,
follow [signed Runtime recovery](../../docs/epatch-batch-release.md#recover-a-signed-runtime-without-lean).
Keep the publisher's original files and get the immutable version response,
CLI pull receipt and exact Runtime from an independent entitled reader.
Use `--reconcile-runtime` to check both signatures and propose one update
offline. Stop on a missing or conflicting identity. Never infer a tier,
weaken a managed publisher's approval requirements or repeat an uncertain upload.
