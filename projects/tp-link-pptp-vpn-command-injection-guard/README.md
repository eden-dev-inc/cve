# TP-Link PPTP VPN Command Injection Guard

A nearby network user can inject commands into the TP-Link ER605 PPTP VPN service when LDAP authentication is enabled. The lab tested an HTTP management route and left the VPN service unverified.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2024_5227.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2024-5227/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
