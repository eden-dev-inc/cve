# pfSense QinQ Interface Name Guard

An authenticated pfSense CE user with permission to edit QinQ settings can save interface data that later causes commands to run as root. The lab checked a single request without testing the later edit.

[Earlier evidence](../../docs/case-studies/CVE_2026_111214.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-111214/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
