---
name: eden-patch-quickstart
description: Start a defensive HTTP/1 callback with the verified Eden SDK or prepare an existing advisory for offline compilation.
---

# Start a patch with Eden CLI 2.22.6

Use a checksum-verified release and the [Linux build prerequisites](../../docs/sdk-catalogue.md#build-unsigned-modules).
For an existing advisory, use its [catalogue entry](../../cve/README.md) and
prepare the selected project with the pinned SDK. Use the separate HTTP/3
compatibility recipe for HTTP/3 entries.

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
eden patch build ./my-patch --compile
```

This writes an unsigned `patches/patch.bin`. Record its digest with the
source and SDK pins. See [offline checks](../eden-patch-offline/SKILL.md),
[release choices](../eden-patch-publish/SKILL.md) and the
[contributor checklist](../eden-cve-contributor/SKILL.md).
