# Webriti ElitePress Theme CSRF on Theme Options Guard

A cross-site request can change options in the ElitePress theme using the permissions of a signed-in WordPress user.

[Earlier evidence](../../docs/case-studies/CVE_2026_125839.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-125839/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The theme accepts a same-origin save, rejects the same form without an Origin header and allows the health check.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
