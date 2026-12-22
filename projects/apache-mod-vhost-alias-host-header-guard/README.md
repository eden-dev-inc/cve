# Apache mod_vhost_alias Host Header Guard

A flaw in Apache HTTP Server's mod_vhost_alias module can corrupt memory while it builds the path for a virtual host.

[Earlier evidence](../../docs/case-studies/CVE_2026_109163.md) · Lab comparison recorded

[Advisory and limits](../../cve/CVE-2026-109163/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Use a short site name and a valid 64-byte hostname at the approved limit.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
