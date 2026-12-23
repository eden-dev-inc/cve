# VeloCloud Orchestrator Internal Route Guard

A remote attacker can reach privileged internal functionality on affected on-premises VeloCloud Orchestrator instances. Header presence alone cannot establish identity or permissions.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-93952/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. One expected refusal.
Check an ordinary read and the documented refusal of a device setting change missing the required field.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
