# NemesIIS Breakout Path Guard

Unsafe processing of request paths during ASP.NET Framework page compilation can allow code execution with the IIS application pool's privileges. Apply the framework security update to address the underlying issue.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-142748/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 4 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Replay the ordinary controls recorded for this module.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
