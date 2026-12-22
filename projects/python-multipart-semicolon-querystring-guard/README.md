# Python-Multipart Semicolon Querystring Guard

Parsing certain URL-encoded forms can exhaust worker CPU in applications using python-multipart. The filter may also reject legitimate large forms with the same separator pattern.

[Earlier evidence](../../docs/case-studies/CVE_2026_53539.md) · Affected product observed (T3 reproduction pack, exact vulnerable release, 3 runs)

[Advisory and limits](../../cve/CVE-2026-53539/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check the recorded ordinary traffic and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
