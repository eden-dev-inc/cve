# Edimax BR6478ACV2 PPTP Username Guard

A buffer overflow in the Edimax BR6478ACV2 router's PPTP settings handler can disrupt service or allow code execution. The lab tested an input length limit without establishing the device's safe threshold.

[Earlier evidence](../../docs/case-studies/CVE_2026_129250.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-129250/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Use a short fictional username for the PPTP form with no password or account details.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
