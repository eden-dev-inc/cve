# Keycloak Reset Credentials Guard

A password reset flaw in the Red Hat build of Keycloak can allow account takeover without email verification. The lab checks for a header and leaves reset token validation to Keycloak.

[Earlier evidence](../../docs/case-studies/CVE_2026_18963.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-18963/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The realm reset form requires an action binding field on POST. The fixture has no account information.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
