# webMethods Integration Server Environment Guard

Affected IBM webMethods Integration Server releases can disclose environment variables and Java runtime details without authentication. Confirm that the affected route is covered before relying on the filter.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-123628/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. One expected refusal.
The fixture rejects an unbound read of the restricted area and allows ordinary help and health reads.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
