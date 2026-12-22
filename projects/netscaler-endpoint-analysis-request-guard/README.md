# NetScaler Endpoint Analysis Request Guard

A memory overflow in NetScaler ADC and Gateway Endpoint Analysis can interrupt service without authentication. The threshold tested in the lab applies only to the sample requests.

[Earlier evidence](../../docs/case-studies/CVE_2026_111334.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-111334/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Use a short status parameter on the assessment route.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
