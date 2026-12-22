# Videojs HTML5 Shortcode XSS Guard

A contributor can use the affected Videojs HTML5 Player shortcode to store script that runs when a visitor views the page.

[Earlier evidence](../../docs/case-studies/CVE_2024_5205.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2024-5205/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
