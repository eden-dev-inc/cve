# pREST GroupBy SQL Injection Guard

A flaw in pREST's grouping filters can let unauthenticated users alter database queries and retrieve rows from tables the API should keep private.

[Earlier evidence](../../docs/case-studies/CVE_2026_104129.md) · Affected product observed (real `prest/prest:v2.3.0` + real Postgres · injected UNION in the generated SQL, cross-table row leaked through the public endpoint)

[Advisory and limits](../../cve/CVE-2026-104129/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
