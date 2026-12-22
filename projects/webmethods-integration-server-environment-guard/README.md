# webMethods Integration Server Environment Guard

Affected IBM webMethods Integration Server releases can disclose environment variables and Java runtime details without authentication. The lab checked a different route and left the environment API unverified.

[Earlier evidence](../../docs/case-studies/CVE_2026_123628.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-123628/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The fixture rejects an unbound read of the restricted area and allows ordinary help and health reads.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
