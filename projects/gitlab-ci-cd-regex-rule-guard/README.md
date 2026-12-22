# GitLab CI/CD Regex Rule Guard

Affected GitLab servers can run untrusted code while validating regular expressions in CI/CD configuration under specific conditions. The lab checked sample requests without running the affected compiler.

[Earlier evidence](../../docs/case-studies/CVE_2026_97229.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-97229/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
