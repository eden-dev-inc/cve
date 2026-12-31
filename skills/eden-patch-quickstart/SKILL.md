---
name: eden-patch-quickstart
description: Build and check one defensive HTTP/1 callback with the Eden CLI and pinned protocol SDK.
---

[Check your tools](../../projects/README.md#check-your-tools) and record `eden --version` before starting.
For a catalogue project, [check the branch](../../projects/README.md#check-the-branch) to compare your CLI starter with the checkout SDK.

# Run a local HTTP/1 project

Use the [Linux setup](../../projects/README.md#try-the-pyjwt-example) and a trusted checkout. Prefer the existing module in the
[project index](../../projects/INDEX.md). Check all release and guard limits.
For an existing `patches/patch.bin`, [retest or rebuild](../../projects/README.md#rebuild-a-project).
Run these commands for a first build.

```sh
project=projects/pyjwt-deeply-nested-token-header-guard
eden patch build "$project"
eden patch test "$project"
```

This example expects 20 matches and five refusals. Verify `runtime.status`
is `isolated_compatible` and `tier` is null. Compare `sdk_sha256` with
`patch.toml` and [both SDK digests](../../projects/README.md#which-sdk-do-these-modules-use).
A successful test checks only the supplied inputs.

## Create an independent patch

Run `eden patch init ./my-patch`. Read the patch version from the starter. Keep the generated marker and exact SDK. Edit
`src/lib.rs` and review the independent expectations in `vectors.json`.
Use `eden_gateway_remediation::http1::Request` and keep the declared decision
mask aligned with the callback. The local emulator accepts complete HTTP/1.1
cases expecting `continue` or `refuse`. For [reviewed edits](../../projects/README.md#choose-block-or-sanitize)
use a compatible CLI and include `edits` only for `expected: edit`. Supply
exact original byte ranges and replacement text. Verify the resulting
request at the receiver. Keep HTTP/3 on its own semantic producer.
Use the [offline producer](../eden-patch-offline/SKILL.md)
for standalone modules and document remaining host checks.

If you write or materially revise the callback, automatically add your
harness-confirmed public model ID once under **Models used to write this patch**
in the project's `README.md`. Preserve earlier entries. For catalogue projects
use `generation_models` in `module.toml` and [regenerate both READMEs](../../projects/README.md#model-attribution).
Follow the [model credit guide](../../docs/model-credits.md). Skip this for
review, builds, tests or docs alone, an opt-out, or a private or unknown ID.
Never guess or copy example IDs.

Move the previous `patches/patch.bin` outside the project before rebuilding.
Run `eden patch build ./my-patch` and `eden patch test ./my-patch`. Keep synthetic test data
free of credentials. A local result confers no deployment or release authority.
Use [synthetic traffic](../eden-patch-traffic/SKILL.md) to exercise the same
decisions and edits on repeatable variations before packaging.
Follow [the contributor guide](../eden-cve-contributor/SKILL.md) for the
catalogue and [publication review](../eden-patch-publish/SKILL.md) for releases.
