# Cisco SD-WAN Manager Admin API Guard

A flaw in the Cisco Catalyst SD-WAN Manager API can grant administrator privileges without authentication. The lab checked for a session header and left the affected request processing unverified.

[Earlier evidence](../../docs/case-studies/CVE_2026_76504.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-76504/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Replay the ordinary controls recorded for this module.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
