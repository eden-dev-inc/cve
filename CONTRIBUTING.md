# Contribute to Eden Sphinx CVE patches

Fork the repository and use a branch for one focused change. Review the
[advisory index](cve/README.md) and open pull requests before starting.
Keep one maintained implementation per advisory. Preserve attribution and
all active scope restrictions.

## Keep the package inputs current

1. Reserve the unique lowercase hyphenated title in [patch-titles.json](cve/patch-titles.json).
   Keep the CVE or GHSA in the advisory field. Use the starter’s patch version.
   Confirm version availability and release authorization separately.
2. Use the [advisory template](docs/case-studies/TEMPLATE.md). Place the source
   metadata in `cve/<ID>/http-request-filter/module.toml`. Keep a clear
   one-paragraph summary in the advisory README.
3. For an eligible HTTP/1 module use `projects/<module>/src/lib.rs` and the
   [current local project layout](projects/README.md#maintain-the-catalogue).
   For a standalone module use `cve/<ID>/http-request-filter/src/lib.rs`.
   Use `http1::Request` or the matching `http3` request types. Keep profile
   declarations and capabilities aligned with the actual callback.
4. Follow the [offline producer guide](docs/sdk-catalogue.md#update-a-module)
   to review the index and update generated plans and Runtime inputs.
   Link the source and its limits in the [advisory articles](docs/case-studies/README.md).
   Include any unresolved guard or release restriction.
5. Review case expectations independently. Record only matching observations
   and remove stale records whenever an input changes. Avoid duplicating
   source, signatures or raw captures in articles.
6. New entries require [reviewed Lean inputs](proof/README.md) and the
   [reproduction evidence set](docs/epatch-standard.md#reproduction-requirements-for-new-contributions).
   Bind the evidence to the exact plan and reviewed source. An unlisted entry
   requires separate release intake. Keep the ledger and its holds intact.

## Check the license boundary

Use [Apache-2.0](LICENSE) for catalogue tooling, documentation and the .epatch
standard. Eden-authored CVE patch code uses [MIT](PATCH-LICENSE). When you
contribute code, identify its origin and confirm you can distribute it under
the applicable terms. Preserve existing licenses and notices for SDK files,
dependencies, examples and third-party material. Flag any uncertainty in your
pull request before packaging.

Follow the [packaging checklist](docs/epatch-standard.md#packaging-notices)
for new releases. Keep immutable published bytes and their distributed terms intact.

## Run the public check

From a full checkout, use Python 3.11+ and Git. Choose your PR target
in place of `origin/main` when stacking a change. The ledger validator
reads an immutable Git tree. If the object is missing in a shallow clone,
fetch it once with `git fetch --no-tags --depth=1 origin "$(python3 -B scripts/check-epatch-inventory.py --source-commit)"`.
The validation command runs offline.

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
python3 -B scripts/check-lean-proofs.py
```

For changes to patch behavior, document the approved synthetic controls and their expected effects. Use the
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
and report aligned with the proposed behavior and current SDK.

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
