# The .epatch bundle standard

This page specifies the `.epatch` artifact itself: what a release bundle
contains, how it is laid out, and how every member is bound. The workflow
pages show how to produce and publish a bundle; this page defines the
result.

## Overview

A `.epatch` is a signed Registry release bundle. One bundle carries one
advisory's complete remediation: the original runtime, the signed proof
evidence, the source and reproducible build inputs, and the manifest that
binds the exact bytes of each member. Replay needs only the bundle and the
trusted verifier kit — no Eden account, no running service, and no access
to Eden's implementation source.

The trust model has three separated authorities by design:

- the **proof authority** signs the proof and bundle statements,
- the **publisher** owns the release identity and its Registry record,
- the **operator** installs and activates on the protected origin.

No single identity holds more than one of these roles, and no bundle
member is trusted without a digest binding.

## Bundle members

An `.epatch` archive contains exactly these members:

| Member | Kind | Purpose |
| --- | --- | --- |
| `runtime.tar` | canonical tar | The exact Runtime TAR from the qualified producer — the original runtime the patch remediates |
| `proof.json` | signed JSON | The standalone signed proof envelope in canonical JSON — the Lean proof terms bound to the artifact identity |
| `build-inputs.tar` | tar | The build, source, and replay inputs to share — exactly the inputs the proof expects |
| `bundle.json` | signed JSON | The independent signer's detached bundle-signature envelope |
| `manifest` | signed JSON | The signed manifest binding every member's exact bytes |
| `targets.json` | JSON | The reviewed software registration document — the Registry software identity and matching records |
| `publisher-statement.json` | JSON | The publisher statement binding the release identity to the source commit |
| `publisher-source.tar` | tar | The authorized redistribution source archive |

The manifest is the index of record: every member appears in it with its
byte count and its SHA-256, and the manifest's own signature binds the
whole set. A member whose digest differs from the manifest entry refuses
before evaluation.

## The manifest

```json
{
  "schema_version": 1,
  "type": "eden-patch-bundle-manifest",
  "advisory": "CVE-<year>-<number>",
  "package": {
    "name": "<module-slug>",
    "version": "<semver>",
    "namespace": "org/<organization UUID>"
  },
  "patch_api_version": "1.0.0",
  "patch_contract_sha256": "<64 hex>",
  "identity": {
    "schema_version": 1,
    "namespace": "...",
    "release_version": "...",
    "package_sha256": "...",
    "manifest_sha256": "...",
    "artifact_sha256": "...",
    "native_manifest_sha256": "..."
  },
  "native_policy": {
    "rust_module": "<underscored slug>",
    "sdk_requirement": "...",
    "stage": "...",
    "capabilities": <decision mask>,
    "required_inputs": <mask>,
    "entrypoint": "eden_http_proof_remediation_v1",
    "native_manifest": "..."
  },
  "publisher": {
    "kind": "organization",
    "researcher_id": "..."
  },
  "compatibility": {
    "schema_version": 1,
    "version": "...",
    "title": "...",
    "summary": "...",
    "visibility": "public",
    "tenant_id": null,
    "researchers": [],
    "affected_component": "...",
    "affected_versions": "...",
    "runtime_requirement": "...",
    "permissions": [],
    "limitations": [],
    "license": "..."
  },
  "members": {
    "runtime.tar": { "sha256": "...", "size_bytes": N },
    "proof.json": { "sha256": "...", "size_bytes": N },
    "build-inputs.tar": { "sha256": "...", "size_bytes": N },
    "bundle.json": { "sha256": "...", "size_bytes": N },
    "targets.json": { "sha256": "...", "size_bytes": N },
    "publisher-statement.json": { "sha256": "...", "size_bytes": N },
    "publisher-source.tar": { "sha256": "...", "size_bytes": N }
  }
}
```

The `identity` block carries nine fields that fix the release in place.
The `native_policy` block carries the module's declared behavior:
`capabilities` is the decision mask (a refusal-only guard declares
`CONTINUE | REFUSE | NEED_MORE` = `11` and submits no edits), and
`required_inputs` is the optional-input mask. The `members` block lists
every member with its size and SHA-256.

## Data layout rules

1. **One advisory per bundle.** The `advisory`, `package.name`, and source
   commit bind one CVE identity. A catalogue release publishes many bundles
   as many records.
2. **Digest-bound members.** Every byte range a member carries is either
   covered by the manifest digest or it does not exist. There are no
   unmanifested members and no trailing data.
3. **Canonical JSON.** Every JSON member is canonical: sorted keys, no
   insignificant whitespace, one trailing line feed. The digest of the
   canonical bytes is the digest of record.
4. **The signature binds the manifest, the manifest binds the members.**
   A signature verifies against exactly one manifest; a manifest verifies
   against exactly one member set.
5. **Algorithms are pinned.** Proof signatures use ML-DSA-65
   (`ML_DSA_SHAKE_256`, pure, empty context). The signature algorithm and
   key fingerprint appear in the envelope so replay selection never
   guesses.
6. **The entrypoint is fixed.** The native export is
   `eden_http_proof_remediation_v1` returning the proof-carrying ABI
   table. The table version, sizes, decision bits, and required-input bits
   are fixed by the manifest's `native_policy`.

## The Patch Contract

A bundle carries its `patch_contract_sha256`: the digest of the signed
Patch Contract that declares the API version (`1.0.0`), the native ABI
identity (`native-http-proof-v1`, version 1), and the pinned artifact
roles (SDK, Lean obligations, proof schema, proof toolchain, emulator).
The Contract is signed independently. The CLI at test time verifies the
bundle against the Contract before evaluating anything.

## Profile variants

Two build-input shapes are supported:

- **Fixed table profile** — the pinned ABI SDK build. `build-inputs.tar`
  carries the approved source closure, Lean solution export, and the
  recorded `abi-sdk-v1.sha256` pin (64 lowercase hex + one line feed).
- **Authored HTTP/1.1 profile** — `build-inputs.tar` carries exactly one
  file, `proof/authored-http1.frame`: the receiving verifier's exact framed
  Rust source with paired native and I/O proof terms. The publisher source
  archive and statement ride as detached attachments.

## Replay

```sh
eden patch bundle replay <bundle>.epatch --trust <kit>
```

Replay verifies, in order: the manifest signature, each member digest
against the manifest, the proof signature against the trusted key, the
proof terms against the Contract pin, and the artifact bytes against the
recorded identity. Any disagreement refuses before evaluation runs. Replay
needs no account and no network — the bundle plus the trusted kit is the
complete input set.

## Evidence tiers

A bundle publishes at Tier 1 with the offline replay above as its complete
qualification. The tier is disclosure, not a gate:

- **Tier 1 `t1_replay`** — the offline bundle replay: theorem and
  exact-artifact checks. The bundle you hold.
- **Tier 2 `t2_installed`** — adds installed activation on the pinned
  image: wrong-ABI, altered-byte, unauthorized-package and resource-bound
  controls, incarnation consistency, emulator parity.
- **Tier 3 `t3_live_origin`** — adds a signed, digest-bound reproduction
  pack from testing against the real software artifact.

The Registry displays tiers and counts side by side; it never ranks and
never refuses publication on tier. Upgrades supply richer evidence for the
same record.

## Where bundles come from

The [`eden patch publish`](skills/eden-patch-publish/SKILL.md) flow assembles
this standard from your project: `test` verifies, `package` compiles and
signs, `publish` registers the exact bundle through the Registry. The
[bundle index](cve/README.md) shows published examples, and the
[catalogue inventory](docs/epatch-migration.csv) tracks the migration
ledger.