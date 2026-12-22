# Tomcat Partial PUT Path Guard

When writes are enabled, partial uploads to Apache Tomcat's Default Servlet can expose or alter files and sometimes lead to code execution. The recorded tests include a missed upload and a rejected benign request.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2025_24813.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2025-24813/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
