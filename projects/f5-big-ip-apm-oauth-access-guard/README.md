# F5 BIG-IP APM OAuth Access Guard

An unauthenticated attacker can execute code on an affected BIG-IP virtual server configured with BIG-IP APM as an OAuth Authorization Server. The local controls cannot establish coverage on the affected product.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-94127/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Use a short fictional application name on the authorization route without credentials.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
