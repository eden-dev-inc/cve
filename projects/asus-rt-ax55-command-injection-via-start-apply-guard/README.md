# ASUS RT-AX55 Command Injection via Start Apply Guard

Authenticated users can run operating system commands through the ASUS RT-AX55 router's settings interface. The lab checked a different settings field from the one in the advisory.

[Earlier evidence](../../docs/case-studies/CVE_2023_39780.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2023-39780/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
