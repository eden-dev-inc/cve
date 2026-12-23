# WordPress Upgrade Staging Path Guard

WordPress can expose temporary installation files during a full core upgrade, potentially allowing code execution without authentication. Review access controls on all staging paths.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-119977/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. One expected refusal.
The staging directory is closed to web requests while the upgrade screen and health page remain available.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
