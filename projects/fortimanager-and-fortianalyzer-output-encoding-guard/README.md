# FortiManager and FortiAnalyzer Output Encoding Guard

Fortinet reports that improper output encoding can let an unauthenticated caller execute code or commands on affected FortiAnalyzer and FortiManager products. The local controls cannot establish coverage on the affected product.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-126170/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 2 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
