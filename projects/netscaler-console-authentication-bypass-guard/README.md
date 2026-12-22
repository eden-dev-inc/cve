# NetScaler Console Authentication Bypass Guard

An unauthenticated remote caller can bypass the NetScaler Console appliance's authentication and reach restricted resources. The lab used a simulated identity header. Coverage of the product's authentication flaw remains unverified.

[Earlier evidence](../../docs/case-studies/CVE_2026_120869.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-120869/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
