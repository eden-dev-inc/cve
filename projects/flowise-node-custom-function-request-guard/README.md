# Flowise Node Custom Function Request Guard

An authenticated Flowise user or API key holder can submit code to the custom function endpoint. When the deployment uses the local NodeVM sandbox, an escape can allow commands to run on the host.

[Earlier evidence](../../docs/case-studies/CVE_2026_46442.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-46442/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
