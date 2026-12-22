# Starlette Host Header Validation Guard

Affected Starlette applications can interpret a request path differently in middleware and routing. This may bypass access controls that rely on a reconstructed URL. The filter checks host header syntax.

[Earlier evidence](../../docs/case-studies/CVE_2026_48710.md) · Affected product observed (T3 reproduction pack, exact vulnerable release, 3 runs)

[Advisory and limits](../../cve/CVE-2026-48710/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check the recorded ordinary traffic and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
