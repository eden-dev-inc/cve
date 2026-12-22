# CrushFTP Admin Takeover via Session Injection Guard

A login bypass in CrushFTP can allow takeover of the server's administrator account. The lab covered a sample login request and left the full authentication flow unverified.

[Earlier evidence](../../docs/case-studies/CVE_2025_31161.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2025-31161/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Submit an empty login form without cookies or account data.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
