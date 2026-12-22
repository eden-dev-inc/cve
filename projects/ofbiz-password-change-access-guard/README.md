# OFBiz Password Change Access Guard

A password-change authentication flaw can let an attacker execute code in affected Apache OFBiz releases. The lab checks for a header without authenticating the user.

[Earlier evidence](../../docs/case-studies/CVE_2026_45434.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-45434/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
