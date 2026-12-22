# UniFi OS Configuration Request Guard

An attacker with network access to an affected UniFi OS device can bypass access controls and make unauthorized system changes. The lab checks for a token header on selected writes without verifying it.

[Earlier evidence](../../docs/case-studies/CVE_2026_34908.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-34908/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The site update POST requires a CSRF header. The fixture checks field presence only.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
