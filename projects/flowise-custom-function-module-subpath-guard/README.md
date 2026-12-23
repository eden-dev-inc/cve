# Flowise Custom Function Module Subpath Guard

A Flowise user with flow creation or update permissions can bypass the Custom Function sandbox's network restrictions through an allowed package's subpath. The attacker can make the server reach internal services or cloud metadata.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-127214/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 2 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
