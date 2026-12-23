# Zyxel GS1900 CGI Request Guard

A buffer overflow in Zyxel GS1900 switch firmware can allow command execution from the local network without authentication. The local controls cannot establish coverage on the affected product.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-7273/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Submit a short display field on the CGI route.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
