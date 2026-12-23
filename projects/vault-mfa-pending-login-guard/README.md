# Vault MFA Pending Login Guard

Affected Vault releases can issue a token for an expired multi-factor login request even after the primary credential changes. The filter checks for a header without validating expiry.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-92738/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. One expected refusal.
Check an ordinary read and the documented refusal of a callback submission missing the required field.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
