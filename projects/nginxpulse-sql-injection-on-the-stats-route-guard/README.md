# NginxPulse SQL Injection on the Stats Route Guard

SQL injection in the NginxPulse statistics API can expose database contents without authentication. The lab filter checked a different query pattern and left the reported database behavior unverified.

[Earlier evidence](../../docs/case-studies/CVE_2026_129171.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-129171/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
