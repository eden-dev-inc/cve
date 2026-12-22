# Airflow Example DAG Param Guard

Unchecked parameters from the Apache Airflow web interface can cause example workflows to execute unintended operating system commands.

[Earlier evidence](../../docs/case-studies/CVE_2022_24288.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2022-24288/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
