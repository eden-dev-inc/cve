# Craft CMS Remote Code Execution Guard

A flaw in Craft CMS image handling can let unauthenticated callers run code on the server. The lab rule checks selected request content without exercising image processing.

[Earlier evidence](../../docs/case-studies/CVE_2025_32432.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2025-32432/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
