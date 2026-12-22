# Collabora CODE Proxy Command Guard

An attacker can send a request to the Nextcloud app's built-in Collabora CODE proxy and run commands when the CODE server is down. The flaw affects the built-in deployment and can be reachable after a restart.

[Earlier evidence](../../docs/case-studies/CVE_2026_110447.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-110447/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
