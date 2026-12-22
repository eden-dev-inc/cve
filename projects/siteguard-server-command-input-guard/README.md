# SiteGuard Server Command Input Guard

A local user can exploit SiteGuard Server Edition's statistics processing to run commands with elevated privileges. The simulated HTTP filter does not cover that local operation.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2026_106931.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-106931/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
