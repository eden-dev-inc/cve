# Johnson Controls FX Server File Access Guard

A vulnerable dependency in Johnson Controls FX Server, FX80, and FX90 can let an attacker access, change, or delete files. The gateway rejected the recorded request before the native filter ran.

[Earlier evidence](../../docs/case-studies/CVE_2025_43867.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2025-43867/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
