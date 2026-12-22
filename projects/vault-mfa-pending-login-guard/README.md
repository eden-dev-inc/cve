# Vault MFA Pending Login Guard

Affected Vault releases can issue a token for an expired multi-factor login request even after the primary credential changes. The filter checks for a header without validating expiry.

[Earlier evidence](../../docs/case-studies/CVE_2026_92738.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-92738/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check an ordinary read and the documented refusal of a callback submission missing the required field.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
