# Airflow MySQL Provider Trigger Guard

The example workflow in Apache Airflow's MySQL provider can pass unsafe connection settings to the operating system, allowing command execution.

[Earlier evidence](../../docs/case-studies/CVE_2023_22884.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2023-22884/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
