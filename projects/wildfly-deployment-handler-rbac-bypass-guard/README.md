# WildFly Deployment-handler RBAC Bypass Guard

The advisory concerns privilege escalation during group changes in Keycloak. The lab modeled deployment permissions in WildFly, leaving advisory coverage unverified.

[Earlier evidence](../../docs/case-studies/CVE_2026_116468.md) · Lab comparison recorded. CVE attribution unverified

[Advisory and limits](../../cve/CVE-2026-116468/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
