# Intel AMT Digest Authentication Guard

A flaw in HTTP Digest authentication can grant remote administrative access to provisioned Intel AMT or ISM devices. The HTTP filter targets web management traffic only.

[Earlier evidence](../../docs/case-studies/CVE_2017_5689.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2017-5689/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The AMT page requires a populated Digest field. The sample header represents a format check only.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
