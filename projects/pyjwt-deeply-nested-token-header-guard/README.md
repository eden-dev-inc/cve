# PyJWT Deeply Nested Token Header Guard

PyJWT can fail while parsing deeply nested token headers before signature verification, causing server errors. The filter applies a conservative nesting limit that may affect valid tokens.

[Earlier evidence](../../docs/case-studies/CVE_2026_102265.md) · Affected product observed (T3 reproduction pack, exact vulnerable release, 3 runs)

[Advisory and limits](../../cve/CVE-2026-102265/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary and quoted values and both sides of the depth limit in five locations using inert example strings.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
