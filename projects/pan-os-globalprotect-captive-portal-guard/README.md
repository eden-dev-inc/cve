# PAN-OS GlobalProtect Captive Portal Guard

A buffer overflow in the PAN-OS User-ID Authentication Portal can allow code execution as root without authentication. The lab applied request size limits on a simulated GlobalProtect route and did not verify the affected portal.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2026_0300.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-0300/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Read the portal login page with a short language preference.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
