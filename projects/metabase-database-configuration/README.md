# Metabase database configuration

Pause database creation, edits and setup checks on Metabase < 0.43.7.3 or >= 0.44.0.0, < 0.44.7.3 or >= 0.45.0.0, < 0.45.4.3 or >= 0.46.0.0, < 0.46.6.4 or >= 1.0.0, < 1.43.7.3 or >= 1.44.0.0, < 1.44.7.3 or >= 1.45.0.0, < 1.45.4.3 or >= 1.46.0.0, < 1.46.6.4. Authorized use stops too. Protection is unverified.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2023-37470/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools). For the first build, run `eden patch build .` and `eden patch test .` here.
To retest, run `eden patch test .` alone. Before rebuilding, [move the old artifact aside](../README.md#rebuild-a-project).
The [test file](vectors.json) contains 27 cases. 10 expected refusals.
Refuse POST on `/api/database` and `/api/setup/validate` and PUT on `/api/database/{id}`. Match one nonempty path segment for the ID. Include one optional trailing slash and any query. [Scope](../../docs/case-studies/CVE_2023_37470.md).

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.

## Patch license

The following license covers the Eden-authored patch code. The SDK and third-party components retain their own terms and notices.

MIT License

Copyright (c) 2026 Eden Development Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the
following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO
EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
USE OR OTHER DEALINGS IN THE SOFTWARE.
