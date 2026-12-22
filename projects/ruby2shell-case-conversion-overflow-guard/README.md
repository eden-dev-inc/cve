# Ruby2Shell Case Conversion Overflow Guard

A memory error during Ruby string case conversion can corrupt the heap and potentially lead to code execution. The recorded tests established memory corruption only. Verify the exact Ruby release and advisory mapping before use.

**Release held.** Resolve the recorded migration hold before release.

[Earlier evidence](../../docs/case-studies/GHSA_34m4_m9fh_gqp5.md) · Affected product observed (the one-byte OOB write reproduced on the real heap of every affected series, through the vendor-documented allocation shape, fixed releases observed clean)

[Advisory and limits](../../cve/GHSA-34m4-m9fh-gqp5/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Use the documented plain ASCII conversion case.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
