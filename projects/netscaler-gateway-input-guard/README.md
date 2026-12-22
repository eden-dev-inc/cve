# NetScaler Gateway Input Guard

A remote unauthenticated attacker can exploit improper input validation to execute commands on affected NetScaler ADC and Gateway systems. The lab tested a query size limit without establishing coverage of the affected input.

[Earlier evidence](../../docs/case-studies/CVE_2026_88771.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-88771/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Select a short display option on the configuration route with an empty JSON object.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
