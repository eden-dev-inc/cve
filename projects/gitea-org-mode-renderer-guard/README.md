# Gitea Org-mode Renderer Guard

Rendering Org-mode documents in a public Gitea repository can expose server files and potentially lead to command execution. The case study reports a simulated comparison and leaves the full chain unverified on Gitea.

[Earlier evidence](../../docs/case-studies/CVE_2026_59774.md) · Fixture comparison recorded (real-product chain not reproduced in Gitea 1.22.6)

[Advisory and limits](../../cve/CVE-2026-59774/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
