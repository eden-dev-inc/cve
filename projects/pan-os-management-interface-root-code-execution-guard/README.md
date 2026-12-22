# PAN-OS Management Interface Root Code Execution Guard

An authenticated attacker with network access to an affected PAN-OS management interface can execute code with root privileges.

[Earlier evidence](../../docs/case-studies/CVE_2026_0322.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-0322/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
