# Tsparticles MCP Unbounded Request Body Guard

An unauthenticated caller can force the affected tsParticles MCP HTTP server to buffer an unbounded request body and exhaust memory.

[Earlier evidence](../../docs/case-studies/CVE_2026_63655.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-63655/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Send a small JSON-RPC ping to the MCP route. The 1 MiB cap remains untested.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
