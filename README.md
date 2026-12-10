# Eden Sphinx CVE patches

Browse virtual patches for published CVEs, with Rust module source, deployment
configuration, API examples and case studies that explain the observed
behavior and where coverage ends.

- [CVE patch bundles](cve/README.md)
- [Build and publish signed .epatch releases](docs/sphinx-epatch.md)
- [Registry migration inventory](docs/epatch-migration.csv)
- [Case study catalogue](docs/case-studies/README.md)
- [Additional case-study module sources](docs/case-studies/modules/README.md)
- [Contribute a patch or improvement](CONTRIBUTING.md)
- [Implement, test and apply a patch with Eden Sphinx](docs/sphinx-remediation.md)

Get started with the [NemesIIS Breakout Path Guard](cve/CVE-2026-142748/README.md)
for CVE-2026-142748 — the freshest minimal bundle — or the
[Log4j JNDI Lookup Guard](cve/CVE-2021-44228/README.md). Each bundle links the
implementation, deployment declaration, API example and the evidence for its
test scope.

## Skills

- [Eden patch quickstart](skills/eden-patch-quickstart/SKILL.md) is the
  five-minute path: install, start a project, test offline.
- [Eden patch publish](skills/eden-patch-publish/SKILL.md) packages and
  publishes: three commands, one browser approval, one receipt.
- [Contribute a CVE bundle](skills/eden-cve-contributor/SKILL.md) covers the
  catalogue layout, naming rules, the checker, and the pull request
  checklist.
- [CVE packaging](skills/cve-packaging/SKILL.md) explains the repository layout,
  patch titles, versions and what belongs in a bundle.
- [Eden Sphinx remediation](skills/eden-sphinx-remediation/SKILL.md) covers
  authoring, testing, packaging and applying a virtual patch.

The [contributor check](CONTRIBUTING.md#run-the-public-check) runs in a fresh
fork. Native builds require the compatible Eden SDK identified in the bundle.
