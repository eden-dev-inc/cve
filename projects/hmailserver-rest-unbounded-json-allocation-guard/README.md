# hMailServer REST Unbounded JSON Allocation Guard

Unbounded JSON parsing in affected Progressive Robot hMailServer can exhaust memory and occupy threads, interrupting mail, REST, and webmail.

[Earlier evidence](../../docs/case-studies/CVE_2026_126613.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-126613/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Send a small TLS reporting document. The 1 MiB cap remains untested.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
