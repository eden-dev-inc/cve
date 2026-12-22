# MemberDash Subscriber Account Takeover via IDOR Guard

A MemberDash subscriber can change another WordPress user's profile and potentially take over an administrator account. The lab checks for a header without verifying ownership.

[Earlier evidence](../../docs/case-studies/CVE_2026_18053.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-18053/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
