# Check Point Management Server Upload Path Guard

An unauthenticated attacker can upload and execute scripts on an affected Check Point Management Server through a directory traversal flaw. Control of the management server can put managed gateway policy and credentials at risk.

[Earlier evidence](../../docs/case-studies/CVE_2026_93616.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-93616/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
