# LiteLLM MCP Stdio Test Request Guard

A caller with access to LiteLLM's MCP test endpoints can submit a stdio configuration that launches a process on the proxy host. The process can access files and credentials available to the proxy account.

[Earlier evidence](../../docs/case-studies/CVE_2026_42271.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-42271/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
