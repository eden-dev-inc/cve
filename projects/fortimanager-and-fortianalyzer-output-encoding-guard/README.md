# FortiManager and FortiAnalyzer Output Encoding Guard

Fortinet reports that improper output encoding can let an unauthenticated caller execute code or commands on affected FortiAnalyzer and FortiManager products. The lab checked selected request content without testing how the appliance encodes output.

[Earlier evidence](../../docs/case-studies/CVE_2026_126170.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-126170/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
