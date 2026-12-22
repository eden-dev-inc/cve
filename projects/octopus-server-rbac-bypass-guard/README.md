# Octopus Server RBAC Bypass Guard

Editing a personal LDAP login in Octopus Server can grant unintended privileges. The lab tested role and team changes in a separate API, leaving coverage of the advisory unverified.

[Earlier evidence](../../docs/case-studies/CVE_2026_105948.md) · Lab comparison recorded. CVE attribution unverified

[Advisory and limits](../../cve/CVE-2026-105948/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
