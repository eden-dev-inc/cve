# Rails Active Storage ImageMagick Coder Guard

This rejected CVE identifier refers to a historical Rails Active Storage test for unsafe file writes during ImageMagick attachment processing. The replacement advisory requires separate verification.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2026_126082.md) · Historical fixture record, rejected CVE identifier

[Advisory and limits](../../cve/CVE-2026-126082/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
