# php2shell Session Upload Progress Guard

PHP applications sharing session files across different serialization settings can misinterpret upload progress data as new session records, potentially allowing code execution. The filter targets uploads that enable progress tracking.

[Earlier evidence](../../docs/case-studies/CVE_2026_115560.md) · Affected product observed (every primitive component reproduced on real PHP 8.2.35, the combined writer-array chain is modeled in the lab fixture — see the honest limits)

[Advisory and limits](../../cve/CVE-2026-115560/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
