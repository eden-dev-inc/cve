# aiohttp Concatenated Stream Guard

Decompressing concatenated streams can stall an aiohttp client or server. The filter limits selected compressed request bodies by size and cannot measure decompression work.

[Earlier evidence](../../docs/case-studies/CVE_2026_128131.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-128131/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Send one empty Brotli stream to the ingestion route. The callback accepts this encoding as well as gzip.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
