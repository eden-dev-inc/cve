# Windchill Deserialization Guard

Unsafe deserialization in PTC Windchill PDMLink and FlexPLM can let an attacker execute code in the affected service.

[Earlier evidence](../../docs/case-studies/CVE_2026_12569.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-12569/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
