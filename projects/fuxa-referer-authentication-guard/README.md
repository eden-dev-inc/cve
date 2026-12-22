# FUXA Referer Authentication Guard

FUXA can grant unauthorized access to a script handler that runs Node.js code. The recorded rule checks selected script requests without verifying credentials or evaluating the referring page.

[Earlier evidence](../../docs/case-studies/CVE_2025_69985.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2025-69985/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
