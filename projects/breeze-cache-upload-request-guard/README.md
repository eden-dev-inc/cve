# Breeze Cache Upload Request Guard

When local Gravatar hosting is enabled, Breeze Cache can write unauthorized files. If the server runs PHP in that directory, this can lead to code execution.

[Earlier evidence](../../docs/case-studies/CVE_2026_3844.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-3844/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
