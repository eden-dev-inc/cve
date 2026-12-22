# Java4Shell Base64 Tail Guard

An OpenJDK Base64 decoding flaw can corrupt heap memory, expose data or lead to code execution. The filter checks for specific malformed inputs.

[Earlier evidence](../../docs/case-studies/CVE_2026_114938.md) · Affected product observed (real heap corruption reproduced on 19 affected runtimes across 7 distributions, 20 runtimes through the full protection lifecycle)

[Advisory and limits](../../cve/CVE-2026-114938/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
