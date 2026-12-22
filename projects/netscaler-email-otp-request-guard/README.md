# NetScaler Email OTP Request Guard

A memory overflow in NetScaler ADC and Gateway email authentication can interrupt access. The lab checked one-time password form sizes without exercising the appliance parser.

[Earlier evidence](../../docs/case-studies/CVE_2026_107415.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-107415/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Submit a short, fictional email address as the only form field.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
