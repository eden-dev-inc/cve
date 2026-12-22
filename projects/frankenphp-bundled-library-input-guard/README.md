# FrankenPHP Bundled Library Input Guard

Outdated libraries in FrankenPHP container images can leave applications exposed to code execution even after base image updates. The HTTP filter checks selected request content only. Verify the installed image and its bundled libraries.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2026_128027.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-128027/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
