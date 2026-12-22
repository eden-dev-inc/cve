# FrankenPHP Brotli Decoder Out-of-bounds Write Guard

Memory corruption in the Brotli decoder bundled with affected static FrankenPHP builds can crash the process, expose data or allow code execution. The filter checks the size of incoming bodies only.

[Earlier evidence](../../docs/case-studies/CVE_2026_128014.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-128014/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Use a complete empty Brotli stream for the PHP echo route. The size cap remains untested.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
