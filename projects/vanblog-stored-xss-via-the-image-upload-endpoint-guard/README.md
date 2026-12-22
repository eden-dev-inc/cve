# VanBlog Stored XSS via the Image Upload Endpoint Guard

A remote attacker can inject script through the affected VanBlog image upload handler. If the script reaches a viewer's browser, it can act with the privileges of that browser session.

[Earlier evidence](../../docs/case-studies/CVE_2026_129259.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-129259/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
