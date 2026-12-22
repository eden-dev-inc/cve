# ReviewX Storefront SVG XXE Guard

The ReviewX plugin for WordPress can expose local files while processing SVG attachments on storefront reviews. The filter checks those attachments for unsafe XML declarations.

[Earlier evidence](../../docs/case-studies/CVE_2026_129015.md) · Affected product observed (the real plugin sanitizer, run in a php container, expanded the external entity into its returned markup)

[Advisory and limits](../../cve/CVE-2026-129015/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Replay the ordinary controls recorded for this module.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
