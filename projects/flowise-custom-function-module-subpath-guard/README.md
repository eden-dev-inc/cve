# Flowise Custom Function Module Subpath Guard

A Flowise user with flow creation or update permissions can bypass the Custom Function sandbox's network restrictions through an allowed package's subpath. The attacker can make the server reach internal services or cloud metadata.

[Earlier evidence](../../docs/case-studies/CVE_2026_127214.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-127214/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
