# ExifTool DjVu Input Guard

Parsing DjVu content in uploaded files can lead to code execution in services that use vulnerable ExifTool releases. The lab checked upload content without running ExifTool.

[Earlier evidence](../../docs/case-studies/CVE_2021_22204.md) · Recorded fixture comparison

[Advisory and limits](../../cve/CVE-2021-22204/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Replay the ordinary controls recorded for this module.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
