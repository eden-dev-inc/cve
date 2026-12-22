# Cisco ISE Privileged API Guard

An unauthenticated remote attacker can bypass Cisco ISE or ISE Passive Identity Connector authentication through an affected API. The lab checks for a session header without authenticating the caller.

[Earlier evidence](../../docs/case-studies/CVE_2026_76460.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-76460/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check an ordinary read and the documented refusal of a device configuration write missing the required field.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
