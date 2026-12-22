# FortiOS CLI File Path Guard

A privileged administrator can use crafted CLI arguments to write or delete files on affected Fortinet appliances. The HTTP test excludes direct CLI and SSH access.

[Earlier evidence](../../docs/case-studies/CVE_2025_61624.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2025-61624/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
