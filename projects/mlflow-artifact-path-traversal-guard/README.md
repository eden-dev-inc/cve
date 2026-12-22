# MLflow Artifact Path Traversal Guard

The MLflow Tracking Server can allow unauthorized file writes outside its artifact directory, potentially leading to code execution. The lab rule missed an encoded path variant.

[Earlier evidence](../../docs/case-studies/CVE_2025_11201.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2025-11201/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Fetch a model file with a plain relative artifact name.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
