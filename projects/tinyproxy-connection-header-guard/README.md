# Tinyproxy Connection Header Guard

A memory handling flaw in Tinyproxy's connection header parser may allow unauthenticated code execution. The recorded native module could not see the affected header and allowed the request through.

[Earlier evidence](../../docs/case-studies/CVE_2023_49606.md) · Declarative comparison, native refusal failed

[Advisory and limits](../../cve/CVE-2023-49606/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Use the recorded ordinary keep-alive option for a proxy request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
