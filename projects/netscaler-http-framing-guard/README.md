# NetScaler HTTP Framing Guard

Affected NetScaler ADC and Gateway deployments may interpret HTTP request boundaries inconsistently, allowing requests to bypass access controls. The gateway rejected the recorded request before the native filter could decide.

[Earlier evidence](../../docs/case-studies/CVE_2026_88773.md) · Gateway framing rejection recorded

[Advisory and limits](../../cve/CVE-2026-88773/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
