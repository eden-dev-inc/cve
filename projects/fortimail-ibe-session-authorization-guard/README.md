# FortiMail IBE Session Authorization Guard

A flaw in FortiMail IBE session authorization can let a caller read or send encrypted mail as another recipient. The lab rule checks for a session header without validating the session.

[Earlier evidence](../../docs/case-studies/CVE_2026_126155.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-126155/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
