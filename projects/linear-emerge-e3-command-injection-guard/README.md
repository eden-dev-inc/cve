# Linear eMerge E3 Command Injection Guard

Linear eMerge E3 access controllers can accept operating system commands without authentication. The lab used a login page and left coverage of the affected card reader handler unverified.

[Earlier evidence](../../docs/case-studies/CVE_2019_7256.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2019-7256/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
