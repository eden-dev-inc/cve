# FortiAuthenticator Authorization Route Guard

Incorrect authorization can let an attacker bypass authentication on affected FortiAuthenticator releases and access protected appliance functions. The lab checks only for the presence of a session header.

[Earlier evidence](../../docs/case-studies/CVE_2026_126251.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-126251/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The fixture rejects an unbound API write using inert preview data and allows ordinary help and health reads.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
