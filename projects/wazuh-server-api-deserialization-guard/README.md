# Wazuh Server API Deserialization Guard

Unsafe handling of data by Wazuh's DistributedAPI can lead to Python code execution on the server. The lab checked sample HTTP requests without exercising DistributedAPI.

[Earlier evidence](../../docs/case-studies/CVE_2025_24016.md) · Synthetic comparison only

[Advisory and limits](../../cve/CVE-2025-24016/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
