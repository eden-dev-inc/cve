# Apache NiFi H2 Connection URL Code Injection Guard

An authorized NiFi user who can configure an H2 database URL in an affected connection-pool service can cause the NiFi process to execute code.

[Earlier evidence](../../docs/case-studies/CVE_2023_34468.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2023-34468/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
