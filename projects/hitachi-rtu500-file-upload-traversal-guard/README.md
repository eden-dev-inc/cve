# Hitachi RTU500 File Upload Traversal Guard

The advisory concerns unsafe spreadsheet formulas in MicroSCADA X SYS600 exports, which can expose data or run code when opened. Confirm that the affected route is covered before relying on the filter.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-9852/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
