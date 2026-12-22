# MeiG FORGE SLT711 Remote Access Command Guard

A flaw in the remote access settings of affected MeiG Smart FORGE_SLT711 devices can allow operating system command execution.

[Earlier evidence](../../docs/case-studies/CVE_2026_36356.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-36356/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
