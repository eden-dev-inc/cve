# rustguac direct role change pause

For rustguac from 1.14.0 to before 1.16.2, pauses direct user role edits even for administrators. Group and custom role changes need separate controls.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2026-162532/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools). For the first build, run `eden patch build .` and `eden patch test .` here.
To retest, run `eden patch test .` alone. Before rebuilding, [move the old artifact aside](../README.md#rebuild-a-project).
The [test file](vectors.json) contains 11 cases. 3 expected refusals.
This prevents legitimate direct role changes too. It is partial containment only. Group assignments, custom roles and existing privileges still require separate controls or the vendor update.

Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment. A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.

## Models used to write this patch

Reported by the author.

- `gpt-6.3-astra`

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
