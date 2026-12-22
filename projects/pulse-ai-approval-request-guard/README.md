# Pulse AI Approval Request Guard

A Pulse user with viewer access can inspect or change another user's AI approval requests. The lab checked for a role header on a different route and left the affected approval API unverified.

[Earlier evidence](../../docs/case-studies/CVE_2026_129428.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-129428/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The fixture rejects a preview submission without the required role marker and allows ordinary help and health reads.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
