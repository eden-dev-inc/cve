# VeloCloud Orchestrator Operator Escalation Guard

A remote caller can access privileged functions in affected on-premises VMware SD-WAN Orchestrator deployments. The lab rule checks selected input patterns and cannot verify operator permissions.

[Earlier evidence](../../docs/case-studies/CVE_2026_114625.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-114625/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
