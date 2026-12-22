# WSO2 JWT Algorithm Guard

Affected WSO2 products can accept tokens with unsupported signing algorithms, potentially allowing account takeover. The filter checks selected unsigned tokens only.

[Earlier evidence](../../docs/case-studies/CVE_2026_5430.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-5430/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
