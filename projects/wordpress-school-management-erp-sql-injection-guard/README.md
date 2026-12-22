# WordPress School Management ERP SQL Injection Guard

WordPress users with access to School Management sorting controls can alter database queries through SQL injection, putting school records at risk.

[Earlier evidence](../../docs/case-studies/CVE_2026_9767.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-9767/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
