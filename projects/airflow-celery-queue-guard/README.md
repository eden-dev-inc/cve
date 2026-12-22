# Airflow Celery Queue Guard

In Apache Airflow deployments using CeleryExecutor, direct broker access can allow commands to run on workers. The filter checks HTTP queue requests only. Direct broker traffic remains outside its scope.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2020_11981.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2020-11981/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The task queue policy requires an Authorization header on writes. The same ordinary JSON body is used for both requests.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
