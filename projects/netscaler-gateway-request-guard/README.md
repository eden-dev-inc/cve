# NetScaler Gateway Request Guard

Memory overflows in NetScaler ADC and Gateway can interrupt service. The lab applied limits to query and form values without establishing a safe size for the appliance.

[Earlier evidence](../../docs/case-studies/CVE_2026_107412.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-107412/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Submit ordinary, empty login fields with a short locale parameter.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
