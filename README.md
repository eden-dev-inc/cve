# Eden Sphinx CVE patches

Browse defensive Rust patches, their deployment examples and the observed
coverage for each advisory. The [offline SDK catalogue](docs/sdk-catalogue.md)
prepares unsigned HTTP/1 and HTTP/3 projects for the beta package format.
The [publication ledger](docs/epatch-migration.csv) records the original
migration separately. Check the Registry receipt for a published version.

To compare model-generated patches, [run the Sphinx 0.13 evaluation](evals/README.md).
You can try one CLI workspace or rehearse all 36 Pi attempts without a model account.

## Check a catalogue entry

Run this from a full checkout with Python 3.11+ and Git.

```sh
python3 -B scripts/check-patches.py --advisory CVE-2026-102265
```

Omit `--advisory` for totals. The [offline report](docs/patch-readiness.md)
separates source checks from release intake and points to the next step.
Use `--base` before opening a pull request.

## Get started with Eden CLI 2.22.6

To work on an existing advisory, open its **Patch inputs and recorded
results** link. The [build guide](docs/sdk-catalogue.md) shows how to
prepare one patch or all 312 projects. No account is needed to compile.

For a new HTTP/1 callback, install the verified CLI and the
[pinned compiler](docs/sdk-catalogue.md#build-unsigned-modules), then run

```sh
eden patch init ./my-patch
# Edit my-patch/src/lib.rs
eden patch build ./my-patch --compile
```

The output is an unsigned ELF in `my-patch/patches/patch.bin`. Use the
[quickstart](skills/eden-patch-quickstart/SKILL.md) for offline setup.

## Package a release

Complete the [Runtime manifest](docs/sdk-catalogue.md#complete-a-runtime-package)
with reviewed publisher and producer data. Run `eden patch build` without
`--compile` to package those bytes. The [bundle standard](docs/epatch-standard.md)
explains the signed four-file format, optional benchmarks and the separate
publisher attachments. See the [publishing guide](skills/eden-patch-publish/SKILL.md)
for available publication paths and receipt checks.

## Browse the catalogue

- [CVE patch bundles](cve/README.md) — every advisory in the catalogue.
- [Case study catalogue](docs/case-studies/README.md) — observed behavior,
  limits, and coverage disclosures per advisory.

## Compare patch generation across models

Model evaluation is optional. The current round collects source results.
See the [measurement and scoring guidance](docs/examples/criterion/README.md#model-comparisons).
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
  (`scripts/check-patches.py`) runs in CI on every pull request.

## Licenses

The catalogue tools, documentation and [.epatch standard](docs/epatch-standard.md)
use [Apache-2.0](LICENSE). Eden-authored CVE patch code uses [MIT](PATCH-LICENSE),
including copies of that code in generated patch projects.

Keep the SDK, dependency and third-party licenses and notices with their files.
For a previously published release, use the terms distributed with that release.
See [packaging notices](docs/epatch-standard.md#packaging-notices) for the
source and Runtime requirements.

## Skills

- [Eden patch quickstart](skills/eden-patch-quickstart/SKILL.md) — the
  HTTP/1 starter and unsigned build.
- [Eden patch offline](skills/eden-patch-offline/SKILL.md) — author,
  compile, verify, and replay entirely offline with only the CLI.
- [Eden patch publish](skills/eden-patch-publish/SKILL.md) — choose a release path
  and check receipts.
- [Contribute a CVE bundle](skills/eden-cve-contributor/SKILL.md) — the
  catalogue layout, checker, and pull-request checklist.
- [CVE packaging](skills/cve-packaging/SKILL.md) — repository layout, titles,
  versions, what belongs in a bundle.
- [Eden Sphinx remediation](skills/eden-sphinx-remediation/SKILL.md) —
  authoring, testing, packaging, applying a virtual patch.

## Reference

- [The .epatch bundle standard](docs/epatch-standard.md) — what a release
  bundle contains, its member layout, and how every member is bound.
- [Build and publish signed .epatch releases](docs/sphinx-epatch.md#current-proof-backed-release-with-cli-2226)
- [Apply a patch with Eden Sphinx](docs/sphinx-remediation.md)
- [Batch releases](docs/epatch-batch-release.md)
- [Registry migration inventory](docs/epatch-migration.csv) — the ledger of
  the 300 advisory migration rows.
- [Additional case-study module sources](docs/case-studies/modules/README.md)

## SDK snapshots

The pinned Eden SDK sources for each release are tagged, not branched. Native
builds always use the compatible SDK identified by the bundle; the pinned
toolchain is selected by the CLI producer.
