# Airflow Bulk Task Instance Dag Guard

A flaw in Apache Airflow's bulk task API can let users with edit access to one workflow change task states in other workflows without permission.

[Earlier evidence](../../docs/case-studies/CVE_2026_41084.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-41084/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The bulk task PATCH requires an Authorization field. The ordinary control also checks that the body and path identify the same DAG.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
