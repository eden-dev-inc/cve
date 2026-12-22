# UniFi OS Command Input Guard

An attacker with network access to an affected UniFi OS device can inject commands. Successful exploitation can compromise the device and disrupt the network it manages.

[Earlier evidence](../../docs/case-studies/CVE_2026_34910.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-34910/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The shared UniFi callback also requires the CSRF header on a clean traffic POST. This test exercises the field requirement only.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
