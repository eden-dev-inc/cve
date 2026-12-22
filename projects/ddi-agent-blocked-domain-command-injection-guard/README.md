# DDI Agent Blocked Domain Command Injection Guard

Affected ManageEngine DDI Central installations can run unintended commands on managed Windows systems when authenticated users change blocked domain policies. The filter checks domain values in those policies.

[Earlier evidence](../../docs/case-studies/CVE_2026_95645.md) · Lab comparison recorded (the vendor-documented injection shapes reproduced at the fixture, cve.now records an authenticated attacker for this advisory)

[Advisory and limits](../../cve/CVE-2026-95645/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
