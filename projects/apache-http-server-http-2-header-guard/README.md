# Apache HTTP Server HTTP/2 Header Guard

A race in Apache HTTP Server's HTTP/2 header processing may allow code execution. The HTTP/1.1 test excludes the affected HTTP/2 stream handling.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2026_119618.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-119618/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
