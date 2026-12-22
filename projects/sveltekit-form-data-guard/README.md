# SvelteKit Form Data Guard

Affected SvelteKit apps can stall while parsing remote forms with many entries, interrupting service. The test limited body size without counting entries.

[Earlier evidence](../../docs/case-studies/CVE_2026_128120.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-128120/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Submit a short URL-encoded contact message.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
