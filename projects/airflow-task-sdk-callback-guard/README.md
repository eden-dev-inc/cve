# Airflow Task SDK Callback Guard

Affected Apache Airflow Task SDK releases can load arbitrary modules when restoring saved callbacks. A workflow author who controls callback data can exceed the intended import restrictions.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-67587/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 4 cases. One expected refusal.
A task PATCH requires an Authorization field. The extra control uses an empty callback description.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
