# Airflow Celery Callback Guard

Unverified callbacks in Apache Airflow's CeleryExecutor can allow anyone with broker write access to run code on workers. The filter checks HTTP requests only. Direct broker traffic remains outside its scope.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2026_68982.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-68982/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The HTTP callback POST requires an Authorization field. Broker and worker coverage remain unverified.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
