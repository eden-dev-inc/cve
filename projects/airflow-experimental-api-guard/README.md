# Airflow Experimental API Guard

Apache Airflow installations with the Experimental API open by default can expose workflow data and controls to anyone who can reach that API.

[Earlier evidence](../../docs/case-studies/CVE_2020_13927.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2020-13927/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
The experimental API requires an Authorization header even for a read. The sample header tests presence only.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
