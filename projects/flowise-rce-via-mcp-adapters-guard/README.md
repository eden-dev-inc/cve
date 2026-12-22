# Flowise RCE via MCP Adapters Guard

An authenticated Flowise user can configure an MCP stdio server to execute arbitrary commands. Code runs with the privileges of the Flowise service and can access its data and credentials.

[Earlier evidence](../../docs/case-studies/CVE_2026_40933.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-40933/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
