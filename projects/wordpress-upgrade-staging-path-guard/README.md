# WordPress Upgrade Staging Path Guard

WordPress can expose temporary installation files during a full core upgrade, potentially allowing code execution without authentication. The filter restricts access to the tested staging paths.

[Earlier evidence](../../docs/case-studies/CVE_2026_119977.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-119977/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The staging directory is closed to web requests while the upgrade screen and health page remain available.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
