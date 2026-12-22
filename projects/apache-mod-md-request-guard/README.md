# Apache mod_md Request Guard

A crafted request can reach a null dereference in affected Apache mod_md request handling and crash a worker.

[Earlier evidence](../../docs/case-studies/CVE_2026_106023.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-106023/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
