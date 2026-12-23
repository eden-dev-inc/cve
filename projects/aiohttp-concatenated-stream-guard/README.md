# aiohttp Concatenated Stream Guard

Decompressing concatenated streams can stall an aiohttp client or server. The filter limits selected compressed request bodies by size and cannot measure decompression work.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-128131/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. Only ordinary traffic is covered. These cases cannot demonstrate mitigation.
Send one empty Brotli stream to the ingestion route. The callback accepts this encoding as well as gzip.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
