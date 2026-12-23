# NetScaler Gateway Buffer Overflow Guard

Affected NetScaler ADC and Gateway virtual servers with DTLS enabled can suffer code execution or service disruption. An HTTP query check excludes the affected transport and parser.

**Release held.** Resolve the advisory hold before release.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-88772/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Choose a display language on the gateway login route without account data.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
