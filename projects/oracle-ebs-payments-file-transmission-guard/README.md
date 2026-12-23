# Oracle EBS Payments File Transmission Guard

An unauthenticated attacker with HTTP access can take over the File Transmission component in affected Oracle Payments releases. The filter checks for a header without authenticating the caller.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-46817/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. One expected refusal.
The file transmission POST requires an Authorization field. The body contains only a report label.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
