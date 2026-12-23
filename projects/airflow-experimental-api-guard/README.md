# Airflow Experimental API Guard

Apache Airflow installations with the Experimental API open by default can expose workflow data and controls to anyone who can reach that API.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2020-13927/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools), then run `eden patch build .` and `eden patch test .` here.
The [test file](vectors.json) contains 3 cases. One expected refusal.
The experimental API requires an Authorization header even for a read. The sample header tests presence only.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
