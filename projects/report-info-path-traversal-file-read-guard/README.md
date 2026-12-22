# Report-Info Path Traversal File Read Guard

Jenkins users with permission to configure jobs can make the Report Info Plugin read reports outside their workspace, exposing other build data.

[Earlier evidence](../../docs/case-studies/CVE_2024_5273.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2024-5273/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
