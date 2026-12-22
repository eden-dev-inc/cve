# FortiMail Secure Email Account Access Guard

Fortinet reports that an authentication flaw in affected FortiMail releases can let an unauthenticated caller access other users' secure email accounts. The lab rule checks for a session header without authenticating the user.

[Earlier evidence](../../docs/case-studies/CVE_2026_126157.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-126157/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
