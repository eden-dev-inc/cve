# PrestaShop Webservice Scope Override Guard

An API key restricted to one PrestaShop store can expose data in other stores or allow changes there, depending on its permissions. The filter cannot verify shop ownership.

[Earlier evidence](../../docs/case-studies/CVE_2026_71531.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-71531/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
