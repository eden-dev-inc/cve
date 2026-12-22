# NemesIIS Breakout Path Guard

Unsafe processing of request paths during ASP.NET Framework page compilation can allow code execution with the IIS application pool's privileges. Apply the framework security update to address the underlying issue.

[Earlier evidence](../../docs/case-studies/CVE_2026_142748.md) · Historical comparison disputed on replay

[Advisory and limits](../../cve/CVE-2026-142748/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Replay the ordinary controls recorded for this module.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
