# hMailServer JSON-reader Complexity DoS Guard

An expensive JSON input can hold worker threads in affected Progressive Robot hMailServer releases and interrupt mail or REST processing.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-126623/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Use a shallow message with ordinary JSON metadata. The nesting limit remains untested.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
