# HCL Commerce Storefront XXE Guard

The HCL Commerce Storefront REST API can resolve external XML entities without authentication, potentially exposing local files or exhausting memory.

[Earlier evidence](../../docs/case-studies/CVE_2026_107950.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-107950/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
