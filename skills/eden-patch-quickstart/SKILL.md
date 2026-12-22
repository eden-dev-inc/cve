---
name: eden-patch-quickstart
description: Start a defensive HTTP/1 callback with the verified Eden SDK or prepare an existing advisory for offline compilation.
---

# Start a patch with Eden CLI 2.38.0

Use a verified build of the Sphinx 0.13 preview and the [Linux prerequisites](../../projects/README.md).
For an existing advisory, use its [project path](../../projects/INDEX.md) with
`eden patch build` and `eden patch test`. No source preparation is needed.
Review the [listener observations](../../projects/PREVIEW.md) for the
matching source, executable and case file. A successful compile alone
leaves the behavior on a listener untested.
Use the [historical SDK guide](../../docs/sdk-catalogue.md) for earlier CLI
versions and the separate HTTP/3 compatibility recipe.

For a new HTTP/1 project, download the pinned public SDK once.

```sh
eden --version
eden patch init ./my-patch
```

Use `eden patch init ./another-patch --offline` with a populated SDK cache.
Initialization and compilation require no publisher account.

## Write the callback

Edit `src/lib.rs` in the starter. Keep the SDK host responsible for the
export and ABI. Declare the actual `STATE_BYTES`, `DECISIONS` and
`REQUIRED_INPUTS`. A refusal-only streaming guard uses
`CONTINUE | REFUSE | NEED_MORE` and submits no edits. Bound every read and
handle incomplete input explicitly. Check ordinary traffic as well as the
intended refusal and document any coverage limits.

```sh
# Replace the starter requests in my-patch/vectors.json
eden patch build ./my-patch
eden patch test ./my-patch
```

This writes an unsigned `patches/patch.bin`. Record its digest with the
source and SDK pins. See [offline checks](../eden-patch-offline/SKILL.md),
[release choices](../eden-patch-publish/SKILL.md) and the
[contributor checklist](../eden-cve-contributor/SKILL.md).
