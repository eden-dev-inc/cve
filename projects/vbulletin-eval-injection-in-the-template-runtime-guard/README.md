# vBulletin Eval Injection in the Template Runtime Guard

Affected vBulletin installations can run unauthorized PHP code while rendering templates. The lab checked selected request text without exercising the public rendering route.

[Earlier evidence](../../docs/case-studies/CVE_2026_61511.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-61511/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Request the second page of a thread using the numeric page parameter.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
