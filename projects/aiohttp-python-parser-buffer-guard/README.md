# aiohttp Python Parser Buffer Guard

Affected aiohttp servers using the pure Python parser can buffer excess data and repeat application operations after a declined protocol upgrade. The lab checked header sizes without testing the parser's behavior.

[Earlier evidence](../../docs/case-studies/CVE_2026_128130.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-128130/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Read the information page with a short language preference.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
