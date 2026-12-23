# Burst Statistics Privileged Request Guard

Affected Burst Statistics releases can let a caller impersonate a WordPress administrator for a single request. Header presence alone cannot establish identity or permissions.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-8181/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 4 cases. 2 expected refusals.
Check an ordinary read and the documented refusal of an analytics write missing the required field.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
