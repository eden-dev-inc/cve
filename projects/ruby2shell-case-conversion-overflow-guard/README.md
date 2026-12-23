# Ruby2Shell Case Conversion Overflow Guard

A memory error during Ruby string case conversion can corrupt the heap and potentially lead to code execution. The local controls cannot establish coverage on the affected product.

**Release held.** Resolve the advisory hold before release.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/GHSA-34m4-m9fh-gqp5/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 6 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Use the documented plain ASCII conversion case.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
