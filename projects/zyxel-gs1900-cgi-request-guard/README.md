# Zyxel GS1900 CGI Request Guard

A buffer overflow in Zyxel GS1900 switch firmware can allow command execution from the local network without authentication. The lab tested a request length limit without establishing a safe threshold for the switch.

[Earlier evidence](../../docs/case-studies/CVE_2026_7273.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-7273/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Submit a short display field on the CGI route.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
