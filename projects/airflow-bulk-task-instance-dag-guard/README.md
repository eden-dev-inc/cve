# Airflow Bulk Task Instance Dag Guard

A flaw in Apache Airflow's bulk task API can let users with edit access to one workflow change task states in other workflows without permission.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-41084/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 4 cases. One expected refusal.
The bulk task PATCH requires an Authorization field. The ordinary control also checks that the body and path identify the same DAG.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
