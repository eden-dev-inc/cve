# Apache mod_vhost_alias Host Header Guard

A flaw in Apache HTTP Server's mod_vhost_alias module can corrupt memory while it builds the path for a virtual host.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-109163/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 4 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Use a short site name and a valid 64-byte hostname at the approved limit.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
