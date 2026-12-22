# dnspython Compression Pointer Chain Guard

Affected dnspython releases can spend excessive CPU time decompressing DNS names. The filter checks selected DNS messages in DNS-over-HTTPS POST requests only. Direct DNS traffic is outside its scope.

[Earlier evidence](../../docs/case-studies/CVE_2026_114605.md) · Affected product observed (T3 reproduction pack, exact vulnerable release, 3 runs)

[Advisory and limits](../../cve/CVE-2026-114605/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check the recorded ordinary traffic and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
