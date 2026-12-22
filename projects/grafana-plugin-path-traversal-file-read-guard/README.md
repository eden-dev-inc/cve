# Grafana Plugin Path Traversal File Read Guard

Grafana's public plugin file handler can expose server files and credentials without authentication. The gateway rejected the recorded traversal request even with the patch disabled.

[Earlier evidence](../../docs/case-studies/CVE_2021_43798.md) · Affected product observed (Grafana 8.3.0, gateway-tier protection)

[Advisory and limits](../../cve/CVE-2021-43798/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Replay the ordinary controls recorded for this module.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
