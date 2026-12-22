# F5 BIG-IP APM OAuth Access Guard

An unauthenticated attacker can execute code on an affected BIG-IP virtual server configured with BIG-IP APM as an OAuth Authorization Server. The lab applied a query size limit without testing the appliance's OAuth handler.

[Earlier evidence](../../docs/case-studies/CVE_2026_94127.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-94127/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Use a short fictional application name on the authorization route without credentials.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
