# NetScaler Gateway Denial of Service Guard

A flaw in NetScaler ADC and Gateway can interrupt access for users who depend on the service. The lab tested an API body size limit without exercising the appliance.

[Earlier evidence](../../docs/case-studies/CVE_2026_88779.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-88779/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Send a small JSON data request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
