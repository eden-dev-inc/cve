# FUXA Scheduler Write Guard

Unauthenticated users can change FUXA schedules that control connected industrial systems. The lab filter checks for a user header without verifying its value.

[Earlier evidence](../../docs/case-studies/CVE_2026_25939.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2026-25939/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Read the scheduler list without requesting a write.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
