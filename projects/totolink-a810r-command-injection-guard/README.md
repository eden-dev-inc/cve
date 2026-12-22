# TOTOLINK A810R Command Injection Guard

TOTOLINK A810R firmware can execute commands through its notice settings without authentication. The lab tested a login form and left the notice settings handler unverified.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2025_28137.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2025-28137/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
