# WGDashboard OS Command Injection Guard

An authenticated WGDashboard user can run commands as root, compromising the host and its WireGuard configuration. Confirm the affected release with the maintainer because the recorded versions conflict.

[Earlier evidence](../../docs/case-studies/CVE_2026_15733.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-15733/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
