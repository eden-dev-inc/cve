# PyJWT Deeply Nested Token Header Guard

PyJWT can fail while parsing deeply nested token headers before signature verification, causing server errors. The filter applies a conservative nesting limit that may affect valid tokens.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-102265/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 20 cases. 5 expected refusals.
Check ordinary and quoted values and both sides of the depth limit in five locations using inert example strings.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
