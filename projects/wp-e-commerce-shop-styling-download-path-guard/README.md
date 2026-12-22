# WP e-Commerce Shop Styling Download Path Guard

A flaw in the WP e-Commerce Shop Styling download handler can expose files outside the download directory to visitors, including configuration files containing credentials.

[Earlier evidence](../../docs/case-studies/CVE_2015_5468.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2015-5468/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
