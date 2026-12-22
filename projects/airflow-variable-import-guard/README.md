# Airflow Variable Import Guard

Missing authentication on Apache Airflow's variable import feature can let callers change the values that control workflow tasks.

[Earlier evidence](../../docs/case-studies/CVE_2021_38540.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2021-38540/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The variable import policy requires an Authorization header for this POST. The import body is unchanged.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
