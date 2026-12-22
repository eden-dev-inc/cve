# PaperCut Database Driver Guard

An attacker who can change database driver settings can cause affected PaperCut servers to load Java classes available on their classpath. The resulting code runs with the PaperCut process's privileges.

[Earlier evidence](../../docs/case-studies/CVE_2026_82078.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-82078/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
