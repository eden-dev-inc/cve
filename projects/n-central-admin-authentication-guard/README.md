# N-central Admin Authentication Guard

An alternate access path lets an attacker bypass authentication on affected N-able N-central versions. The lab checks for a session header without verifying it.

[Earlier evidence](../../docs/case-studies/CVE_2026_18556.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-18556/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The admin device POST requires a session field. The fixture checks field presence only.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
