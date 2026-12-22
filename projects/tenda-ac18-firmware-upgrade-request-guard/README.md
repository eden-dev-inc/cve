# Tenda AC18 Firmware Upgrade Request Guard

Missing authenticity checks in the Tenda AC18 upgrade handler can allow untrusted firmware to take control of the router. The lab filter checks upgrade requests without verifying firmware signatures.

[Earlier evidence](../../docs/case-studies/CVE_2026_129258.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2026-129258/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
