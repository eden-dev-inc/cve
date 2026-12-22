# Airflow Queued Event Edit Guard

In Apache Airflow, users with read access to a workflow can delete queued asset events, preventing the scheduler from starting expected runs.

[Earlier evidence](../../docs/case-studies/CVE_2026_75157.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-75157/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check an ordinary read and the documented refusal of an event edit missing the required field.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
