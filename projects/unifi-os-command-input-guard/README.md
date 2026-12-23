# UniFi OS Command Input Guard

An attacker with network access to an affected UniFi OS device can inject commands. Successful exploitation can compromise the device and disrupt the network it manages.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-34910/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. One expected refusal.
The shared UniFi callback also requires the CSRF header on a clean traffic POST. This test exercises the field requirement only.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
