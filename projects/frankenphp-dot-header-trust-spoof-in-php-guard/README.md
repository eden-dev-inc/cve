# FrankenPHP Dot-header Trust Spoof in PHP Guard

FrankenPHP can treat client-supplied headers as trusted identity information, allowing impersonation. The lab checked two header names on one route.

[Earlier evidence](../../docs/case-studies/CVE_2026_128023.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-128023/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Read a profile with only the ordinary host header.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
