# PrestaShop Webservice Customer Records Guard

A PrestaShop API key with customer permissions for one shop can expose or change customer records in another shop, risking account takeover. The lab checks a single shop identifier.

[Earlier evidence](../../docs/case-studies/CVE_2026_71519.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-71519/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
