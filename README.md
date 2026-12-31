# Eden Sphinx CVE patches

Find a CVE or GHSA in the [local project index](projects/INDEX.md). Each row
links to a Rust module or explains why that entry needs a different test.
You can [check a project or the whole branch](projects/README.md#check-the-branch)
with your installed CLI. Read the case study and [release status](docs/patch-readiness.md) before
using a module. A published version needs its own Registry receipt.

See [model credits](docs/model-credits.md) to record which models helped
write a patch or find a released version by its author-reported model ID.

## Test a patch from your checkout

[Check your CLI and Sphinx image](projects/README.md#check-your-tools) first. The checkout includes the [protocol SDK](projects/sdk/).
All 314 HTTP/1 and seven HTTP/3 candidates use this exact build. The
[project index](projects/INDEX.md) includes 310 Block projects, one
[Block or Sanitize project](projects/README.md#choose-block-or-sanitize)
that requires edit support, and ten standalone sources.
Try PyJWT from the root without signing in.
These commands assume a first build. For an existing `patches/patch.bin`,
[retest or rebuild](projects/README.md#rebuild-a-project).

```sh
eden --version
project=projects/pyjwt-deeply-nested-token-header-guard
eden patch build "$project"
eden patch test "$project"
```

Expect 20 cases and `runtime.status` of `isolated_compatible`.
[Check your CLI and the target image](projects/PREVIEW.md#current-checkout)
before [trying shadow mode](projects/README.md#try-a-module-on-a-test-listener).
On the [target image](projects/PREVIEW.md#signed-files-on-the-target-image),
PyJWT blocked five of 20 cases and forwarded 15. Log4j edited three of
five requests in Sanitize mode. Local checks grant no evidence tier or
Lean verification.

To compare model-generated patches, [run the pinned Sphinx evaluation](evals/README.md).
You can try one CLI workspace or rehearse all 36 Pi attempts without a model account.

## Check a catalogue entry

Run this from a full checkout with Python 3.11+ and Git.

```sh
python3 -B scripts/check-patches.py --advisory CVE-2026-102265
```

Omit `--advisory` for totals. The [offline report](docs/patch-readiness.md)
separates source checks from release intake and points to the next step.
Use `--base` before opening a pull request.

## Write a new HTTP/1 module

Initialize a starter with the matched CLI and [pinned compiler](projects/README.md).
Use `eden_gateway_remediation::http1::Request`. Replace the example callback
and its two example cases together.

```sh
eden patch init ./my-patch
# Edit my-patch/src/lib.rs and my-patch/vectors.json
eden patch build ./my-patch
eden patch test ./my-patch
```

Use the generated patch version. Check release availability separately.
The output is an unsigned ELF in `my-patch/patches/patch.bin`. Use the
[quickstart](skills/eden-patch-quickstart/SKILL.md) for offline setup.

## Package a release

For the isolated workflow, follow [private packaging](projects/README.md#optional-private-packaging).
The [offline SDK catalogue](docs/sdk-catalogue.md) prepares unsigned candidates
for both HTTP profiles. Respect all guard and intake holds.
Keep the [publication ledger](docs/epatch-migration.csv)
and native evidence bound to their recorded releases. The [bundle standard](docs/epatch-standard.md)
explains the signed four-file format, optional benchmarks and the separate
publisher attachments. See the [publishing guide](skills/eden-patch-publish/SKILL.md)
for available publication paths and receipt checks.

## Browse the catalogue

- [CVE patch bundles](cve/README.md) — every advisory in the catalogue.
- [Model attribution](projects/README.md#model-attribution) — how to keep
  the model IDs in both generated READMEs in sync with the source.
- [Case study catalogue](docs/case-studies/README.md) — vendor references,
  affected components and coverage limits, including 68 advisory-only entries.

## Compare patch generation across models

Model evaluation is optional. A frozen study uses independently pinned research inputs.
Use the [project kit](projects/README.md) for catalogue builds.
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
  compile and verify using the pinned producer and CLI.
- [Synthetic patch traffic](skills/eden-patch-traffic/SKILL.md) — compare
  valid traffic and expected interventions offline before packaging.
  Try the [JSON example](projects/README.md#generate-json-examples) or
  ask a compatible agent to use `$eden-patch-traffic` from this checkout.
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
- [Build and publish signed .epatch releases](docs/sphinx-epatch.md)
- [Apply a patch with Eden Sphinx](docs/sphinx-remediation.md)
- [Batch releases](docs/epatch-batch-release.md)
- [Release intake](docs/patch-readiness.md#release-intake) covers the
  [original 300](docs/epatch-migration.csv) and [later additions](docs/epatch-supplement.csv).

## Protocol SDK

Use the [SDK shipped with these projects](projects/sdk/release.json).
Verify [both SHA-256 digests](docs/sdk-catalogue.md#verify-the-sdk) before use.
The starter version belongs to the patch. Each release requires an
independent review of its name, version, target and evidence.
