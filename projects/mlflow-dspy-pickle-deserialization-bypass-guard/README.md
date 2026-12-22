# MLflow Dspy Pickle Deserialization Bypass Guard

Unsafe handling of dspy models in MLflow can bypass deserialization safeguards and allow code execution when the service loads a model.

[Earlier evidence](../../docs/case-studies/CVE_2026_96775.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-96775/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
