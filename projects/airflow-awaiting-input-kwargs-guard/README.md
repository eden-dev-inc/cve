# Airflow Awaiting Input Kwargs Guard

An Apache Airflow workflow author can cause the scheduler to load arbitrary modules while processing tasks awaiting input. This can exceed the author's intended privileges.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-67260/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 4 cases. One expected refusal.
A task PATCH requires an Authorization field. The extra control uses an empty next_kwargs object.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
