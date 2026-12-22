# Gogs Contents Symlink Guard

The Gogs contents API can follow symbolic links outside a repository, allowing file overwrites and possible code execution. Request path checks alone cannot resolve symbolic links on the host.

[Earlier evidence](../../docs/case-studies/CVE_2025_8110.md) · Partial coverage in the lab

[Advisory and limits](../../cve/CVE-2025-8110/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
