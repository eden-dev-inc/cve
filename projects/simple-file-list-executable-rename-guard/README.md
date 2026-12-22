# Simple File List Executable Rename Guard

The Simple File List rename function can allow an uploaded file to run as PHP with web server privileges. The recorded route restriction also blocked ordinary renames, and the native module failed to import.

[Earlier evidence](../../docs/case-studies/CVE_2020_36847.md) · Declarative comparison, native import blocked

[Advisory and limits](../../cve/CVE-2020-36847/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
Check ordinary traffic using the documented route and a separate health request.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
