# VeloCloud Orchestrator Internal Route Guard

A remote attacker can reach privileged internal functionality on affected on-premises VeloCloud Orchestrator instances. The lab checks for a session header without validating its value.

[Earlier evidence](../../docs/case-studies/CVE_2026_93952.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-93952/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check an ordinary read and the documented refusal of a device setting change missing the required field.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
