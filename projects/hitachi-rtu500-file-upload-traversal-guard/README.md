# Hitachi RTU500 File Upload Traversal Guard

The advisory concerns unsafe spreadsheet formulas in MicroSCADA X SYS600 exports, which can expose data or run code when opened. The lab tested RTU500 upload paths, leaving advisory coverage unverified.

[Earlier evidence](../../docs/case-studies/CVE_2026_9852.md) · Lab comparison recorded. CVE attribution unverified

[Advisory and limits](../../cve/CVE-2026-9852/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary requests based on the advisory’s example routes and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
