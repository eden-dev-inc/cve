# Eden patch publish

Package and publish a verified patch with the Eden CLI. Three commands, one
browser approval, one receipt. The trust boundaries are designed so you never
hold raw key material and nothing publishes unverified.

## The three commands

```sh
eden patch test      # offline verify: contract, proof, artifact — pre-signing
eden patch package   # compile and sign — pauses once for key custody
eden patch publish   # register through the Registry — one command
```

Run them in order. Each refuses before doing anything if the previous stage
did not pass.

## package — the one browser pause

`eden patch package` compiles the release bundle, verifies it, and pauses at
the signature:

1. The CLI prints a statement digest and opens a device approval URL.
2. Your browser opens (or you paste the URL). Sign in as your organization
   and complete fresh multi-factor authentication.
3. Packaging resumes automatically with the enrolled publisher key.

This pause is the trust model working: the proof authority, the publisher,
and the operator are always separate identities. Approving in the browser is
the only human step in the entire flow.

Work from a private directory. The CLI defaults its output to `.eden-dist/`
with the right permissions; a writable parent directory is refused.

## publish — one command, one receipt

```sh
eden patch publish
```

Registers the signed bundle through the live Registry. On success the CLI
prints:

- the Registry URL of your published patch,
- its immutable version ID,
- and its ledger line in the catalogue.

Copy that receipt into your records. Publication is immutable — identical
retries return the same version.

## Session expiry

Approved sessions expire. If `package` or `publish` returns an
authentication error (`Registry device approval could not be verified` or an
HTTP 401 from licensing), re-run:

```sh
eden patch login
```

Approve in the browser again and continue. Plan to run test through publish
in one sitting.

## Before you publish

- `eden patch whoami` shows your approved publisher identity and its scope.
- `eden patch test` passes offline. If it refuses, the bundle does not
  publish — fix the source, never the verifier.

## Evidence tiers

Your patch is fully publishable at Tier 1: the complete proof replayed
offline against your exact artifact. Tier 2 (installed activation on the
real image) and Tier 3 (a signed reproduction pack tested against the real
software) are upgrades you choose to supply later; they change your
catalogue entry's disclosed evidence, never its publishability.

## Worked example

The [NemesIIS breakout guard bundle](../cve/CVE-2026-142748/README.md)
(CVE-2026-142748) shows a complete refusal-only guard, its deployment
declaration, and its case study — the minimal complete bundle shape.