# Eden patch quickstart

Publish a verified defensive patch with the Eden CLI in three commands. This
skill is the five-minute path: install, start a project, test it offline.

## Install

Download the released Eden CLI for your platform and verify its archive
checksum against the published release digest before use.

```sh
eden --version
```

First run needs a one-time browser approval that enrolls your publisher key:

```sh
eden patch key enroll
```

Your browser opens a device approval. Sign in as your organization, complete
multi-factor authentication, and approve the enrollment. You never hold raw
key material — the enrolled key is invoked through your approved session.

## Start a project

```sh
eden patch init ./my-patch
cd my-patch
```

The starter pins its own SDK and build toolchain. You edit only
`src/lib.rs`. You touch nothing else.

## Write the guard

`src/lib.rs` is a `no_std` callback that inspects an original HTTP/1.1 frame
and returns a decision: continue, refuse, or need more input. Find the
closest advisory in the [bundle index](../cve/README.md) and copy its
layout as a starting point.

Keep these rules:

- Declare `STATE_BYTES`, `DECISIONS`, and `REQUIRED_INPUTS` constants.
- Refuse-only guards use `CONTINUE | REFUSE | NEED_MORE` and submit no edits.
- Read bytes with bounded scans; never allocate, never panic.

## Test offline

```sh
eden patch test
```

This verifies your patch entirely offline: the signed Patch Contract, the
Lean proof replay, and the exact compiled artifact. Nothing leaves your
machine. A passing test means the bundle is ready to package.

## What success prints

- Toolchain: the pinned compiler the CLI producer selects. Never build with
  system `rust`; the wrong toolchain produces an artifact the verifier
  refuses.
- Contract digest, proof digests, and the artifact identity, all matching.

## Next

- [Work offline](eden-patch-offline/SKILL.md) — author, compile, verify,
  and replay entirely offline with only the CLI.
- [eden patch publish](eden-patch-publish/SKILL.md) — package and publish.
- [Contributing a CVE bundle](eden-cve-contributor/SKILL.md) — the catalogue
  layout, required files, and the checker.