# Bundled Brotli Stream Guard

Memory corruption in affected Brotli decoders can cause crashes, disclose data or allow code execution. The filter limits HTTP body size without inspecting the compressed stream.

[Earlier evidence](../../docs/case-studies/CVE_2026_111497.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-111497/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Send an empty Brotli stream to the echo route. The size cap remains untested.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
