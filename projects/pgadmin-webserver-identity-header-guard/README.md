# pgAdmin Webserver Identity Header Guard

An unauthenticated attacker who can reach an affected pgAdmin 4 instance with Webserver authentication enabled can impersonate a user, including an administrator. The lab checked one example identity header without verifying proxy trust.

[Earlier evidence](../../docs/case-studies/CVE_2026_86863.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-86863/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
