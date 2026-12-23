# Cisco SD-WAN Administrative Takeover Guard

A peering authentication flaw in Cisco Catalyst SD-WAN can grant administrative privileges and allow changes to network configuration. The affected control connection is outside HTTP request scope.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-20182/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. One expected refusal.
The configuration POST requires a binding field. The placeholder represents no live session.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
