# Cisco ASA and FTD SSL VPN Request Guard

Affected Cisco ASA and FTD devices using secondary SSL VPN authentication can restart unexpectedly, interrupting VPN access. The lab checked form size without testing the appliance's authentication logic.

[Earlier evidence](../../docs/case-studies/CVE_2026_76418.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-76418/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Pass an empty login form through the portal callback without account data.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
