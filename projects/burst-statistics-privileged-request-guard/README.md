# Burst Statistics Privileged Request Guard

Affected Burst Statistics releases can let a caller impersonate a WordPress administrator for a single request. The lab checks for a header without validating application passwords.

[Earlier evidence](../../docs/case-studies/CVE_2026_8181.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-8181/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check an ordinary read and the documented refusal of an analytics write missing the required field.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
