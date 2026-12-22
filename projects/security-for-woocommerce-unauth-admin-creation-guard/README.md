# Security For WooCommerce Unauth Admin Creation Guard

A visitor can exploit the affected Security For WooCommerce temporary-user action to create a WordPress account with a chosen role. The native module failed to import in the recorded test.

[Earlier evidence](../../docs/case-studies/CVE_2026_100109.md) · Tier 2 import failed

[Advisory and limits](../../cve/CVE-2026-100109/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
