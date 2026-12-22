# Jenkins CLI File Read Guard

Jenkins CLI argument expansion can expose files readable by the controller, with the amount disclosed depending on permissions and file format. The recorded WebSocket request stopped at the gateway before the module could inspect it.

[Earlier evidence](../../docs/case-studies/CVE_2024_23897.md) · Affected product observed (Jenkins 2.440, WebSocket protocol gap blocks the vector at the interlay)

[Advisory and limits](../../cve/CVE-2024-23897/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
