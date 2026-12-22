# Switchvox SQL Injection Guard

SQL injection in Sangoma Switchvox can expose or alter database records without authentication and may allow code execution. The lab checked request text without exercising the affected XML field.

[Earlier evidence](../../docs/case-studies/CVE_2026_9586.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-9586/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
