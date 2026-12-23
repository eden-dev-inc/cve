# FrankenPHP Brotli Decoder Out-of-bounds Write Guard

Memory corruption in the Brotli decoder bundled with affected static FrankenPHP builds can crash the process, expose data or allow code execution. The filter checks the size of incoming bodies only.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-128014/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Use a complete empty Brotli stream for the PHP echo route. The size cap remains untested.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
