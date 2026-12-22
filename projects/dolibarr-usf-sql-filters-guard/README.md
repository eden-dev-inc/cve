# Dolibarr USF SQL Filters Guard

A flaw in Dolibarr REST search filters can expose restricted account data to authenticated callers and put accounts at risk of takeover.

[Earlier evidence](../../docs/case-studies/CVE_2026_133476.md) · Lab comparison recorded (fixture mirroring the upstream 24.0.2/24.0.3 parser semantics, read from the vendor tags)

[Advisory and limits](../../cve/CVE-2026-133476/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
