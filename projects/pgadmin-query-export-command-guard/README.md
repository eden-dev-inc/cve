# pgAdmin Query Export Command Guard

Under specific database settings, pgAdmin 4 query exports can let authenticated users run commands on the host. The lab checked query text without exercising the export feature.

[Earlier evidence](../../docs/case-studies/CVE_2026_116241.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-116241/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
