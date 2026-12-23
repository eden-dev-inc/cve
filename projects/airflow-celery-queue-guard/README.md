# Airflow Celery Queue Guard

In Apache Airflow deployments using CeleryExecutor, direct broker access can allow commands to run on workers. The filter checks HTTP queue requests only. Direct broker traffic remains outside its scope.

**Release held.** Resolve the advisory hold before release.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2020-11981/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. One expected refusal.
The task queue policy requires an Authorization header on writes. The same ordinary JSON body is used for both requests.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
