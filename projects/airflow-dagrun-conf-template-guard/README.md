# Airflow DagRun Conf Template Guard

Apache Airflow workflows that pass untrusted trigger settings to shell commands can let users run commands with task privileges. This affects workflows based on the unsafe documentation example.

[Earlier evidence](../../docs/case-studies/CVE_2026_42252.md) · Affected product observed (Apache Airflow 2.10.5)

[Advisory and limits](../../cve/CVE-2026-42252/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
