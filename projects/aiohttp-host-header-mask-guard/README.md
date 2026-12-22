# aiohttp Host Header Mask Guard

A long Host header can make an affected aiohttp server take excessive time to reject it when a configured domain mask contains multiple wildcards. The lab used header size and structure limits without measuring server processing time.

[Earlier evidence](../../docs/case-studies/CVE_2026_128124.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-128124/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check two valid hostnames at 128 and 129 bytes. Both have fewer than 16 dots.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
