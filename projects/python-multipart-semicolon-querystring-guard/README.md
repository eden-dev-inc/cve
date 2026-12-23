# Python-Multipart Semicolon Querystring Guard

Parsing certain URL-encoded forms can exhaust worker CPU in applications using python-multipart. The filter may also reject legitimate large forms with the same separator pattern.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-53539/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 2 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Check the recorded ordinary traffic and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
