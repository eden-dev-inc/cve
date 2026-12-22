# NotificationX Unauth Shortcode Execution Guard

A visitor can use the affected NotificationX preview path to read private or unpublished posts and invoke registered shortcodes.

[Earlier evidence](../../docs/case-studies/CVE_2026_119302.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-119302/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
