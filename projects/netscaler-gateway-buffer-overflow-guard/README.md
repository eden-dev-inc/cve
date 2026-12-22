# NetScaler Gateway Buffer Overflow Guard

Affected NetScaler ADC and Gateway virtual servers with DTLS enabled can suffer code execution or service disruption. The HTTP query test excludes the affected transport and parser.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2026_88772.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-88772/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Choose a display language on the gateway login route without account data.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
