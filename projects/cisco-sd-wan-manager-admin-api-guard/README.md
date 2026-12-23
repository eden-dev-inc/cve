# Cisco SD-WAN Manager Admin API Guard

A flaw in the Cisco Catalyst SD-WAN Manager API can grant administrator privileges without authentication. Verify authentication and authorization at the application boundary.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-76504/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 8 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Replay the ordinary controls recorded for this module.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
