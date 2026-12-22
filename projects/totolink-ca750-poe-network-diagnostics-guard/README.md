# TOTOLINK CA750-PoE Network Diagnostics Guard

A remote caller can inject operating-system commands into the network diagnostics handler on an affected TOTOLINK CA750-PoE. The lab checked sample requests without running the device firmware.

[Earlier evidence](../../docs/case-studies/CVE_2026_9514.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-9514/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
