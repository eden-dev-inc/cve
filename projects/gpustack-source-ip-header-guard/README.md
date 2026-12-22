# GPUStack Source IP Header Guard

GPUStack may grant administrator privileges when it trusts a client-supplied source address. The filter checks selected loopback address claims.

[Earlier evidence](../../docs/case-studies/CVE_2026_102895.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-102895/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
