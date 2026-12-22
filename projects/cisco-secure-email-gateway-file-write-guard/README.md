# Cisco Secure Email Gateway File Write Guard

Affected Cisco Secure Email Gateways with file reputation enabled can allow unauthorized file writes and root command execution while processing attachments. The HTTP upload test excludes email delivery.

[Earlier evidence](../../docs/case-studies/CVE_2026_76519.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-76519/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
