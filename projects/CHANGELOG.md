# Local project kit

## Unreleased

### 1.0.0 · EDEN-4794

The [walkthrough](README.md#check-your-tools) checks installed commands and the selected image.
The first kit contains 301 [local CLI projects](INDEX.md) and links to
11 standalone sources. Each module starts at `0.1.0`. The kit and the
[protocol SDK](README.md#which-sdk-do-these-modules-use) have independent
versions. Both the CLI and the offline producer require exact SDK bytes.

Both project generators include the full MIT patch notice in the source
`LICENSE` and in the README used by both archives. The SDK retains its
own license. [Rebuild instructions](README.md#rebuild-a-project) explain
how to preserve the existing executable.

All 305 HTTP/1 callbacks and seven HTTP/3 adapters use protocol imports.
All 11 standalone modules compiled with the expected ABI export and zero
imports. Nine modules passed 139 [isolated SDK controls](../proof/sdk-control-results.csv).

Two private CLI builds passed all 739 [local cases](../proof/local-checks-2.38.2.csv)
across 301 projects. The [local run](PREVIEW.md#local-cli-check) reproduced
every ordered decision and executable digest.
Of these, 695 expect continuation and 44 expect refusal. Only 39 modules have
both kinds. On the [private Sphinx 0.13 preview](PREVIEW.md), all 739
requests reached the origin once in shadow mode. Enforcement stopped all
44 expected refusals before the origin without worker errors. No build or
control grants a verification tier or publication approval.

A separate [signed PyJWT check](PREVIEW.md#test-a-signed-pyjwt-file)
confirmed the same five refusals under direct and promoted enforcement.
Removing the module restored all 20 baseline responses on the test listener.
