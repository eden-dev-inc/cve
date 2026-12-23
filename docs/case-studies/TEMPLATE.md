# Advisory contribution template

Use `CVE-YYYY-NNNN` or the assigned GHSA. Copy the advisory heading, one
plain summary paragraph and the link into `cve/<ID>/README.md`.

```markdown
# Descriptive patch title

Describe the affected component, the impact and a concrete scope limitation.

[Module and release limits](http-request-filter/README.md)
```

See an [HTTP/1 module declaration](../../cve/CVE-2026-102265/http-request-filter/module.toml)
and its [unsigned manifest inputs](../../cve/CVE-2026-102265/http-request-filter/epatch/epatch.toml.in).
[Check your tools](../../projects/README.md#check-your-tools) and use the
[protocol SDK](../sdk-catalogue.md). Read the patch version from the generated
declaration. Verify name and version availability separately before release.
Generate the advisory links and plan with `--write-layouts`.

## Advisory article

Name the file by replacing hyphens in the advisory ID with underscores.
Start with the component and advisory ID, a direct link to the canonical
source, the advisory page and current restrictions. Link the actual CLI
project if supported. Explain what the control cases cover and where the
application still needs independent testing. For advisory-only material
make the absence of a current module explicit.

For a supported project, report the exact CLI build, SDK and source digests,
case count and expected continuations and refusals in the review. Link the
measurement record from the article. Explain any missing refusal cases or
unsupported profile. Report a listener result only for an observed run on
the specified image. Keep publication and enrollment records separate.

Include vendor references, attribution, affected software versions,
known fixes and severity where supported. Put evidence for a new contribution
in the [reviewed evidence layout](../epatch-standard.md#reproduction-requirements-for-new-contributions).
Do not embed signatures, source copies, benchmark dumps, unverified tier
claims or release credentials in the article.
