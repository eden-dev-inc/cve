# CWP Authorization Bypass in the Remote API Guard

A flaw in Control Web Panel can let a password recovery token grant access to the remote API and allow commands to run as the affected user. The lab checked for a header without testing the token exchange.

[Earlier evidence](../../docs/case-studies/CVE_2026_124021.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-124021/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Replay the ordinary controls recorded for this module.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
