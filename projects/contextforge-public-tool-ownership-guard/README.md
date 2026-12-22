# ContextForge Public Tool Ownership Guard

A ContextForge user with team-scoped import permission can overwrite public tools, resources, and prompts owned by other tenants. The lab used a simulated tools route and left the affected bulk import operation unverified.

[Earlier evidence](../../docs/case-studies/CVE_2026_110178.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-110178/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
