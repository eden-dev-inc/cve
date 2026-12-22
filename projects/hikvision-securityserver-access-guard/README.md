# Hikvision SecurityServer Access Guard

Unauthenticated callers can bypass the camera web server's access checks and retrieve sensitive information from affected Hikvision firmware. The recorded assessment covers access to a specific camera route only.

[Earlier evidence](../../docs/case-studies/CVE_2017_7921.md) · Route-level assessment

[Advisory and limits](../../cve/CVE-2017-7921/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The SecurityServer read requires an Authorization header. This check covers presence only.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
