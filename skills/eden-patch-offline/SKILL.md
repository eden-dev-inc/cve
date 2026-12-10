---
name: eden-patch-offline
description: Author, compile, verify, and replay an Eden patch entirely offline with only the released CLI and its vendored SDK — no network, no running service, no repository checkout beyond the starter.
---

# Author an Eden patch offline

Everything up to the signature runs with the network disconnected. The only
step that needs a browser is the one that signs.

## What the CLI carries

The released CLI vendors its own SDK, build toolchain, and verifier kit:

- `eden patch init` stages the pinned SDK and the starter project.
- `eden patch build --compile` compiles the guarded source with the SDK
  producer's pinned toolchain.
- `eden patch test` verifies the bundle offline: the signed Patch Contract,
  the Lean proof replay, and the exact compiled artifact.

None of these steps contact a service. Install once, then work disconnected.

## Start offline

```sh
eden patch init ./my-patch
cd my-patch
```

The starter carries the SDK. You edit only `src/lib.rs`.

## Write the guard

`src/lib.rs` is a `no_std` callback over the original HTTP/1.1 frame:

- Declare `STATE_BYTES`, `DECISIONS`, and `REQUIRED_INPUTS`.
- Refusal-only guards use `CONTINUE | REFUSE | NEED_MORE` and submit no
  edits.
- Read bytes with bounded scans; never allocate, never panic.

Find the closest advisory shape in the
[bundle index](../cve/README.md) if you are modeling a published CVE;
otherwise start from the generated example.

## Compile offline

```sh
eden patch build --compile --output .eden-dist/package.tar .
```

The CLI producer selects the pinned toolchain. Never build with system
`rust` — a compiler outside the producer's pin produces an artifact the
verifier refuses. The output directory must be private; the CLI defaults to
`.eden-dist/` with the correct permissions.

## Verify offline

```sh
eden patch test
```

This replays the full evidence chain on your machine: the contract identity,
the proof, the artifact bytes. Nothing transmits. A passing test is the
complete pre-signature qualification — it is exactly what the Registry later
verifies again at publication.

## Stage the signing inputs offline

```sh
eden patch bundle prepare .eden-dist/package.tar \
  --proof .eden-dist/proof.json \
  --build-inputs ./build-inputs \
  --output .eden-dist/prepare-out
```

This writes the build-input archive and the exact canonical statement
digest — the bytes the signer signs — all offline. Reconnect only when you
are ready to sign.

## Replay a published bundle offline

A signed bundle from the Registry replays the same way, with no account and
no running service:

```sh
eden patch bundle replay <bundle>.epatch --trust <kit>
```

Verification compares the bundle's proof and artifact bytes against the
trusted kit. The Registry's record and your local replay agree byte for
byte or the replay refuses.

## Where the network returns

Only two steps use the network, and only one is yours:

1. `eden patch key enroll` — the one-time browser approval with fresh MFA
   that enrolls your publisher key. You never hold raw key material.
2. `eden patch publish` — registers the signed bundle through the Registry.

Everything else — authoring, compiling, testing, staging, replaying — stays
on your machine.

## Next

- [Eden patch publish](../eden-patch-publish/SKILL.md) — the signing pause
  and the publication receipt.
- [Eden patch quickstart](../eden-patch-quickstart/SKILL.md) — the
  five-minute path with first-run setup.