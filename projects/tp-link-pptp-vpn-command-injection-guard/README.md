# TP-Link PPTP VPN Command Injection Guard

A nearby network user can inject commands into the TP-Link ER605 PPTP VPN service when LDAP authentication is enabled. Confirm that the affected route is covered before relying on the filter.

**Release held.** Resolve the advisory hold before release.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2024-5227/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 2 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
