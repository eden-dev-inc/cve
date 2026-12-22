# Ivanti EPM Core API SQL Guard

A SQL injection flaw in Ivanti Endpoint Manager Core can allow code execution on the management server without authentication.

[Earlier evidence](../../docs/case-studies/CVE_2026_121653.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-121653/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
