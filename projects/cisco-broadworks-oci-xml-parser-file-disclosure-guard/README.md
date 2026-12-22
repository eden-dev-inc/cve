# Cisco BroadWorks OCI XML Parser File Disclosure Guard

An unauthenticated caller can exploit external entity resolution in the affected Cisco BroadWorks OCI XML parser to read configuration information.

[Earlier evidence](../../docs/case-studies/CVE_2026_20320.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-20320/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
