# Airflow XCom Deserialization Guard

Apache Airflow can deserialize task data from workflow authors inside the scheduler during dependency checks, crossing the intended boundary between task and scheduler privileges.

[Earlier evidence](../../docs/case-studies/CVE_2026_86829.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-86829/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check an ordinary read and the documented refusal of a task data write missing the required field.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
