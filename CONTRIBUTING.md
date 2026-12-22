# Contribute to Eden Sphinx CVE patches

Fork [eden-dev-inc/cve](https://github.com/eden-dev-inc/cve), then clone your
fork and branch from its current `main`.

```sh
git clone https://github.com/YOUR-HANDLE/cve.git
cd cve
git switch -c improve-log4j-jndi-lookup-guard
```

Start at the [bundle index](cve/README.md) or search for the CVE ID. A bundle's
README links its code, deployment example, API and case study. For a new adapter, put the source
in `cve/<CVE-ID>/<adapter>/src/lib.rs`. For an existing guard,
follow the [revision guide](docs/sdk-catalogue.md#repair-a-guard) and keep
historical sources tied to their original commits and digests.

For a new CVE, use the [case study and bundle template](docs/case-studies/TEMPLATE.md).
Add the bundle, both catalogue links and a reservation in
[`cve/patch-titles.json`](cve/patch-titles.json) in the same PR. Publish the
T3 reproduction results under `cve/<CVE>/<adapter>/evidence/`: the canonical
signed `reproduction-pack.json` and pack signature, exact affected artifact pin,
boundary corpus and decision vectors, pre/post captures, admission and decision
receipts, run observations, bindings, and a README summarizing the exact-artifact
telemetry. Include source-bound Lean proofs under `cve/<CVE>/<adapter>/proof/`
(`RequestReadiness.lean` plus a decision proof); follow
[the catalogue Lean proofs](proof/README.md). Follow [docs/epatch-standard.md](docs/epatch-standard.md#published-reproduction-results). Use the advisory ID
for the folder and a unique descriptive patch title for the package. Keep the
title free of project branding and release numbers. Carry the release separately
in the registry's SemVer field and the bundle metadata.

## Keep the package inputs current

Include the [local project and independent test cases](projects/README.md#maintain-the-catalogue)
for supported HTTP/1 modules. Use the existing profile and document
the limitation for edit-capable or HTTP/3 modules. Keep withdrawn guards
out of the runnable set. A local project never replaces the evidence for
the original SDK or signs a new release.

Start the advisory README with its title, a concise plain-text summary and
the patch link shown in the [layout guide](docs/sdk-catalogue.md#refresh-the-public-layouts).
Review changes to the SDK index, then run
`python3 -B scripts/prepare-sdk-catalogue.py --write-layouts`. Commit the generated
pages, `epatch/candidate.json` and `epatch/epatch.toml.in` with their sources.
Keep release-only metadata, compiled artifacts and signing material out of Git.
The [bundle standard](docs/epatch-standard.md) explains the later handoff.

When repairing an existing guard, preserve the sources used by older proofs.
Follow the [SDK revision guide](docs/sdk-catalogue.md#repair-a-guard).
Include an ordinary request that must pass, a scoped policy boundary and an
incomplete input. For edits, check the exact resulting bytes and the rejected
edit path. Record unsupported cases explicitly before requesting publication.

## Check the license boundary

Use [Apache-2.0](LICENSE) for catalogue tooling, documentation and the .epatch
standard. Eden-authored CVE patch code uses [MIT](PATCH-LICENSE). When you
contribute code, identify its origin and confirm you can distribute it under
the applicable terms. Preserve existing licenses and notices for SDK files,
dependencies, examples and third-party material. Flag any uncertainty in your
pull request before packaging.

Follow the [packaging checklist](docs/epatch-standard.md#packaging-notices)
for new releases. Leave historical release bytes and their terms intact.

## Run the public check

From a full checkout, use Python 3.11+ and Git. Choose your PR target
in place of `origin/main` when stacking a change.

```sh
base=$(git merge-base HEAD origin/main) &&
python3 -B scripts/check-patches.py --base "$base"
```

[Read the result](docs/patch-readiness.md). Add `--advisory CVE-2021-44228`
to see a single entry or `--json` for the machine-readable report. The
command checks the whole catalogue and applies the new-entry requirements
against the base. The same command runs in CI. A passing source check
does not authorize publication. Lean replay is a separate operation.

```sh
python3 scripts/check-lean-proofs.py --lean-bin /path/to/lean/bin
```

For changes to patch behavior, include repeatable benign and advisory-shaped
probes and their expected application effects. Use the
[Sphinx walkthrough](docs/sphinx-remediation.md) for the native build and staging
check. Include the exact SDK/host version and observed results when available.
A fresh checkout can run the public check without an Eden account. If you lack
the compatible SDK or staging access, say which checks are pending so a
maintainer can reproduce them before release.

## Submit a pull request

Push your branch to your fork and open a pull request against `eden-dev-inc/cve:main`.
Include the CVE ID, what the change prevents, which legitimate traffic should
still work, test commands and results, and any remaining coverage limits.
Use sanitized fixtures and logs. For a code change, keep the deployment example
and report aligned with the proposed behavior while preserving historical evidence.

## Maintainer handoff

GitHub is the contribution entry point. For an accepted change, carry the merged
GitHub commit and its CVE-specific diff into the corresponding GitLab publishing
source before the next publication of that CVE. Record the GitHub PR and commit
in that change. Apply the accepted bundle, tests and report changes to the
existing source and resolve any overlapping authoring changes there.

Before publishing a new wave, compare the outgoing files for each affected CVE
against current GitHub `main`. Preserve accepted changes and review any
divergence before updating an existing bundle or case study. For example,
from the GitLab checkout, compare the outgoing version of these paths with the
latest public revision:

```sh
git fetch --no-tags https://github.com/eden-dev-inc/cve.git main
git diff FETCH_HEAD -- cve/CVE-2021-44228 docs/case-studies/CVE_2021_44228.md
```

The diff shows what publication would change relative to GitHub. Validate any
changed behavior in staging, then use the registry's release process for changed
package bytes. After publication, verify the source diff and the registry's
source commit, version and archive digest.
Follow the [signed .epatch release workflow](docs/sphinx-epatch.md) for proof
and source verification, and record the immutable Registry result in the
[migration inventory](docs/epatch-migration.csv). Check the inventory against the
pinned Git tree with `python3 scripts/check-epatch-inventory.py`.
