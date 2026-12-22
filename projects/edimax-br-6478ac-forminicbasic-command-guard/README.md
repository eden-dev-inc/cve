# Edimax BR-6478AC formiNICbasic Command Guard

The wireless configuration handler in Edimax BR-6478AC routers can allow remote command execution. The lab used a simulated route and left the affected handler unverified.

[Earlier evidence](../../docs/case-studies/CVE_2026_9441.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-9441/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
