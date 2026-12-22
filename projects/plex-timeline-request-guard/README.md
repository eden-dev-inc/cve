# Plex Timeline Request Guard

An authenticated Plex Media Server caller can make the affected transcoding endpoint contact arbitrary internal or external addresses. The recorded rule checks timeline requests and leaves the affected transcoding route outside its scope.

[Earlier evidence](../../docs/case-studies/CVE_2026_96655.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-96655/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
