# aiohttp Multipart Post Guard

Multipart parsing in aiohttp can exceed configured limits or stall the event loop, disrupting service. The lab checked incoming body size only.

[Earlier evidence](../../docs/case-studies/CVE_2026_128127.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-128127/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Send a complete multipart form with a short text field.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
