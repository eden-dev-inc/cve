# phpAfterShell Session Upload Progress Guard

Interrupted writes to PHP upload progress records can corrupt file-based sessions. PHP may later treat damaged data as new session records, potentially allowing code execution. The filter targets uploads that enable progress tracking.

[Earlier evidence](../../docs/case-studies/CVE_2026_126714.md) · Affected product observed (the splice promoted by the real PHP session decoder on every affected series, real kills inside the handler's write, and the unauthenticated pre-script write on a real Apache SAPI)

[Advisory and limits](../../cve/CVE-2026-126714/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
