# Eden Sphinx CVE patches

Browse defensive Rust patches, their deployment examples and the observed
coverage for each advisory. The [offline SDK catalogue](docs/sdk-catalogue.md)
prepares unsigned HTTP/1 and HTTP/3 projects for the beta package format.
The [publication ledger](docs/epatch-migration.csv) records the original
migration separately. Check the Registry receipt for a published version.

## Get started (five minutes)

1. Install the released Eden CLI and verify its checksum.
2. Start a project and test it entirely offline:

```sh
eden patch init ./my-patch
cd my-patch
# edit src/lib.rs — the only file you touch
eden patch test          # offline: contract, proof, artifact — pre-signing
```

Then read the [quickstart skill](skills/eden-patch-quickstart/SKILL.md).

## Publish a patch

Three commands, one browser approval, one receipt:

```sh
eden patch test          # verify offline
eden patch package       # compile + sign (pauses once for browser custody)
eden patch publish       # register through the Registry
```

The [publish skill](skills/eden-patch-publish/SKILL.md) covers the browser
approval, session expiry, and the post-publish receipt.

## Browse the catalogue

- [CVE patch bundles](cve/README.md) — every advisory in the catalogue.
- [Case study catalogue](docs/case-studies/README.md) — observed behavior,
  limits, and coverage disclosures per advisory.

## Compare patch generation across models

Start with the [Pi reference workflow](evals/PI.md). Run one model across
36 scheduled attempts and submit its reproducible report. Pi version checks
run automatically. Other harnesses have separate comparisons.

The [researcher guide](evals/README.md) explains how to give each model the
same prompt, SDK and twelve defensive patch tasks. A passing trial requires
a working Rust callback and independent Tier 2 installed evidence.
The [software image guide](evals/IMAGES.md) covers application controls,
repeatable input selection and the evidence needed to claim a real effect.

## Contribute

- [Contribute a bundle](CONTRIBUTING.md) — fork, branch, the naming rules,
  the reservation, and the checker.
- [Contributor skill](skills/eden-cve-contributor/SKILL.md) — the layout,
  naming rules, checklist, and what CI enforces.
- The [contributor check](CONTRIBUTING.md#run-the-public-check)
  (`scripts/check-bundles.py`) runs in CI on every pull request.

## Skills

- [Eden patch quickstart](skills/eden-patch-quickstart/SKILL.md) — the
  five-minute path: install, enroll once, start, test.
- [Eden patch offline](skills/eden-patch-offline/SKILL.md) — author,
  compile, verify, and replay entirely offline with only the CLI.
- [Eden patch publish](skills/eden-patch-publish/SKILL.md) — package and
  publish, the custody pause, sessions, receipts.
- [Contribute a CVE bundle](skills/eden-cve-contributor/SKILL.md) — the
  catalogue layout, checker, and pull-request checklist.
- [CVE packaging](skills/cve-packaging/SKILL.md) — repository layout, titles,
  versions, what belongs in a bundle.
- [Eden Sphinx remediation](skills/eden-sphinx-remediation/SKILL.md) —
  authoring, testing, packaging, applying a virtual patch.

## Reference

- [The .epatch bundle standard](docs/epatch-standard.md) — what a release
  bundle contains, its member layout, and how every member is bound.
- [Build and publish signed .epatch releases](docs/sphinx-epatch.md)
- [Apply a patch with Eden Sphinx](docs/sphinx-remediation.md)
- [Batch releases](docs/epatch-batch-release.md)
- [Registry migration inventory](docs/epatch-migration.csv) — the ledger of
  the 300 advisory migration rows.
- [Additional case-study module sources](docs/case-studies/modules/README.md)

## SDK snapshots

The pinned Eden SDK sources for each release are tagged, not branched. Native
builds always use the compatible SDK identified by the bundle; the pinned
toolchain is selected by the CLI producer.
