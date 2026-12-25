# Log4j JNDI Lookup Guard

Affected Apache Log4j installations can perform unsafe JNDI lookups when logging untrusted text, potentially running code with service privileges. Update Log4j to address inputs outside the filtered HTTP field.

[Current source](src/lib.rs) · [Advisory and limits](../../cve/CVE-2021-44228/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools). For the first build, run `eden patch build .` and `eden patch test .` here.
To retest, run `eden patch test .` alone. Before rebuilding, [move the old artifact aside](../README.md#rebuild-a-project).
The [test file](vectors.json) contains 5 cases. 3 expect exact edits, 0 expect refusal and 2 expect unchanged delivery. Local tests check proposals only.

[Choose Block or Sanitize](../README.md#choose-block-or-sanitize) on a test listener. Block is the default. Sanitize requires support from the CLI and the running listener. Verify the corrected bytes, byte length and delivery count at your application.
Check one or two body replacements at original byte offsets and preserve ordinary ASCII and UTF-8 text.

Only exact marker matches in eligible unsigned plain text on POST /api/log HTTP/1.1 are covered. Other request lines pass unchanged. Upgrade the application. A local pass grants no verification tier or Lean evidence.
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
