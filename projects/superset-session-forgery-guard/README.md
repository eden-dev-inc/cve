# Superset Session Forgery Guard

Apache Superset installations that retain the default signing secret can accept forged administrator sessions. The lab rule checks selected cookie patterns. Rotate the secret to address the underlying issue.

[Earlier evidence](../../docs/case-studies/CVE_2023_27524.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2023-27524/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
