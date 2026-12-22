# Joomla HTMLView Layout Guard

Joomla's HTMLView layout parameter can be used for local file inclusion. The flaw exposes files the server process can read and that the application would otherwise keep outside the view.

[Earlier evidence](../../docs/case-studies/CVE_2026_40383.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-40383/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
