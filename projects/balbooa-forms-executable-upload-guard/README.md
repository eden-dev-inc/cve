# Balbooa Forms Executable Upload Guard

An unauthenticated attacker can upload executable files through affected Balbooa Forms installations and run code on the Joomla server.

[Earlier evidence](../../docs/case-studies/CVE_2026_56291.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-56291/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
