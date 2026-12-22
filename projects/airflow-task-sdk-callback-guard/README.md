# Airflow Task SDK Callback Guard

Affected Apache Airflow Task SDK releases can load arbitrary modules when restoring saved callbacks. A workflow author who controls callback data can exceed the intended import restrictions.

[Earlier evidence](../../docs/case-studies/CVE_2026_67587.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-67587/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
A task PATCH requires an Authorization field. The extra control uses an empty callback description.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
