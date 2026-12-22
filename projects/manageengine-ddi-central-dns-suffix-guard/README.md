# ManageEngine DDI Central DNS Suffix Guard

A ManageEngine DDI Central user can change Windows DHCP subnets without permission and may run commands on the managed server. The lab checked DNS suffixes without verifying subnet permissions.

[Earlier evidence](../../docs/case-studies/CVE_2026_75869.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-75869/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
