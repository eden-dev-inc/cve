# Hubleys Upload Content Type Guard

Uploading a dashboard background in Hubleys can expose viewers to active content served under the dashboard's origin. The filter checks the upload's declared type only. It cannot enforce how the server delivers the file.

[Earlier evidence](../../docs/case-studies/CVE_2026_67444.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-67444/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
