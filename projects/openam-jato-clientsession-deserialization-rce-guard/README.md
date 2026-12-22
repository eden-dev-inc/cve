# OpenAM jato.clientSession Deserialization RCE Guard

An unauthenticated caller can bypass the affected OpenAM Java deserialization restrictions and execute code on the identity server.

[Earlier evidence](../../docs/case-studies/CVE_2026_33439.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-33439/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
