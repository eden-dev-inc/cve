# Aiohttp CookieJar Resource Exhaustion Guard

Handling response cookies can exhaust CPU or memory in affected aiohttp clients. The lab inspected incoming request headers and left client cookie storage and redirects untested.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/CVE_2026_128125.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-128125/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Use ordinary display preferences to check one cookie, the eight-cookie allowance and the ninth-cookie refusal.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
