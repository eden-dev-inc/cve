# WordPress REST Batch Route and SQL Guard

A flaw in WordPress batch routing can bypass endpoint checks. Combined with a separate query flaw, it may lead to code execution.

[Earlier evidence](../../docs/case-studies/CVE_2026_63030.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-63030/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
