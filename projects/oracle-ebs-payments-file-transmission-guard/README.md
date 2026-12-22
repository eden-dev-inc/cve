# Oracle EBS Payments File Transmission Guard

An unauthenticated attacker with HTTP access can take over the File Transmission component in affected Oracle Payments releases. The filter checks for a header without authenticating the caller.

[Earlier evidence](../../docs/case-studies/CVE_2026_46817.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-46817/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The file transmission POST requires an Authorization field. The body contains only a report label.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
