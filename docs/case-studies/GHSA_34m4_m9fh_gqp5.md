# Ruby2Shell: one-byte heap overflow in Ruby case conversion (GHSA-34m4-m9fh-gqp5)

A memory error during Ruby string case conversion can corrupt the heap and potentially lead to code execution. The local controls cannot establish coverage on the affected product.

[Current source](../../projects/ruby2shell-case-conversion-overflow-guard/src/lib.rs) · [Advisory and limits](../../cve/GHSA-34m4-m9fh-gqp5/README.md) · [Package inputs](../../cve/GHSA-34m4-m9fh-gqp5/http-request-filter/epatch/README.md)

[CLI project](../../projects/ruby2shell-case-conversion-overflow-guard/README.md) · [Cases](../../projects/ruby2shell-case-conversion-overflow-guard/vectors.json)

Use the documented plain ASCII conversion case.
Only continuation is covered. These controls cannot demonstrate mitigation.

**Blocked.** Resolve the recorded hold before release.

## Affected software

| Field | Advisory information |
| --- | --- |
| Affected component and versions | Ruby string case conversion — ruby 3.3.13 and earlier, 3.4.0–3.4.12, 4.0.0–4.0.9; 3.2 and older EOL (back to 2.4.0) |
| Fixed release | 3.3.14, 3.4.13, 4.0.10 ([ruby/ruby@d582f8f](https://github.com/ruby/ruby/commit/d582f8f13d700d8e39714d3a8f11eb4bd2bc69f0)) |
| Severity | Critical (vendor-rated; CVSS pending with the CVE) |

## References

- [Vendor advisory](https://verialabs.com/ruby2shell/)
- [GitHub advisory](https://github.com/ruby/ruby/security/advisories/GHSA-34m4-m9fh-gqp5)
- [ruby/ruby@d582f8f](https://github.com/ruby/ruby/commit/d582f8f13d700d8e39714d3a8f11eb4bd2bc69f0)
