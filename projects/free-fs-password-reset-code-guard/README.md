# free-fs Password Reset Code Guard

Missing attempt limits on free-fs password recovery can lead to account takeover. The filter checks for a reset header and cannot enforce attempt limits or verify a reset session.

[Earlier evidence](../../docs/case-studies/CVE_2026_129161.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-129161/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
