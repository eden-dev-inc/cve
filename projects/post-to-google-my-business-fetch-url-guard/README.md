# Post to Google My Business Fetch URL Guard

The Post to Google My Business plugin can allow WordPress contributors to make the server contact unintended hosts, including internal services. The lab test excludes the affected preview API.

[Earlier evidence](../../docs/case-studies/CVE_2026_127217.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-127217/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
