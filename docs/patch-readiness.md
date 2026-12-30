# Check an advisory before use

From a complete Git checkout with Python 3.11 or newer, run the offline check.

```sh
python3 -B scripts/check-patches.py --advisory CVE-2026-102265
python3 -B scripts/check-patches.py --json
```

The checker validates the whole catalogue before showing a single advisory.
Use `--base origin/main` for pull requests. A shallow checkout needs the
[comparison and ledger commits](../CONTRIBUTING.md#run-the-public-check).
These checks run offline without building Rust code, connecting to a
listener or verifying a signature.

You can also [run the installed CLI on clean copies](../projects/README.md#check-the-branch).
To compare files with this checkout's [release target](../proof/release-target.json),
add `--cli "$(command -v eden)"` for the installed Linux AMD64 binary,
`--image "$SPHINX_ARCHIVE"` for the original Full OCI archive, or both.
The checker reads the files without running them. A match leaves the
listener status unchanged.

## Read the result

The JSON schema `eden.catalogue.readiness.v2` reports the SDK archive and
manifest digests, project kit version, intake counts and local observations.
The top-level `matched_cli` and `matched_archive` fields contain release
metadata for each matching file. An omitted option gives a null result.
Under `advisories` each key identifies one CVE or GHSA.

| Field | Meaning |
| --- | --- |
| `guard_source`, `source_sha256` | Canonical callback path and digest checked against its plan |
| `candidate_version`, `profile`, `abi_version` | Unsigned patch version, source profile and host ABI |
| `guard_hold`, `notice`, `note` | Guard restriction, advisory caution and ledger qualification note |
| `software_review` | Known problem with the software declaration. Includes a code, guidance and a link to the reviewed record. A null value means no warning is recorded. |
| `measured_versions` | `cli` identifies the current offline run. `sphinx_target` is the intended listener. `sphinx_target_cli` records which CLI ran the retained listener checks when available. `sphinx_release_cli` and `sphinx_release` identify the earlier installed pair. `listener_cli` and `sphinx` identify the preview. |
| `local.status`, `local.path` | Availability of a local project or reason for its absence |
| `local.cases`, `local.refusal_cases`, `local.edit_cases` | Total requests, explicit refusals and edit proposals. Subtract refusals and edits from the total to count ordinary requests. |
| `local.continuations_only` | True when no case exercises a refusal or edit. Standalone entries have a null value and are excluded from `continuations_only_count`. |
| `local.project_actions` | Actions offered by the checked project. An empty list means no local project. The running listener must support the chosen action. |
| `local.cli`, `local.cli_artifact_sha256` | Released CLI result and executable digest, independent of listener status |
| `local.supplemental_review` | A separate check needs review. Stop before signing, publishing or enforcing this module. A null value means no unresolved check is recorded. |
| `local.target_listener` | `pending` while awaiting a reviewed target run, `unavailable` for a standalone source, or the [observed decisions](../proof/README.md#target-listener-observations) for that exact image |
| `local.ordinary_refusal_warning` | A prior check found a [refused ordinary request](verification/request-compatibility.md#ordinary-refusals). A false value only means this warning was not recorded. |
| `local.route_samples` | The number of [route samples](verification/request-compatibility.md#route-samples) tested separately and how many the emulator refused. A null value means there is no separate comparison for that project. |
| `local.route_listener_overlap` | Exact route requests also observed for this module on the target listener. `cases` counts each request once and `refused` counts refusals during enforcement. Zero means the checks ran with no matching examples of that kind. A null value means one of the two checks is absent. |
| `local.branch_cli` | When present, version and module digest from a separate [branch run](../proof/branch-checks.json) |
| `local.service_fixture` | A completed [isolated Service comparison](../projects/PREVIEW.md#service-fixture) for these cases, or `unmeasured` |
| `local.sphinx_release` | Observed on the released image with the published CLI. `both_decisions`, `continuations_only` and `refusals_only` describe the tested outcomes. `unmeasured` means no matching release check. |
| `local.preview` | A matching earlier image observation, compile-only check or no matching measurement |
| `evidence` | Presence of a reviewed Lean binding and a reproduction record. Replay and independent verification are separate. |
| `intake`, `next_action` | Recorded release state and the next required review |

Before choosing a Registry target, check `software_review` even if the
emulator passed. The checker reads a local snapshot of review decisions.
Compare the linked record with the current issuer and vendor information.
Use `software_review_counts` to group the warnings in the selected report.

| Code | What to do before publication |
| --- | --- |
| `missing_product` | Identify the vendor, product and affected versions from a primary source. Never substitute a test ID. |
| `scope_review` | Reconcile the project with the named component, affected releases and the operation it can actually protect. |
| `rejected_id` | Exclude this ID. Review any replacement independently. |
| `protocol_mismatch` | Confirm the affected protocol reaches a compatible module on the selected listener. |

These warnings leave the ledger unchanged. Always verify the software ID
and affected versions, even for entries without a warning.

Use `cli_counts` for the [current offline results](../proof/cli-current.json)
and `target_listener_counts` for the target image. The
[earlier CLI record](../proof/cli-encoding-2.41.1.json),
[release listener record](../proof/sphinx-released-0.13.0.json) and
[older preview record](../proof/preview-2.38.2.json) bind the tables to the
[exact project files](../proof/README.md#verify-the-preview-inputs). A listener
row requires a local pass with the same executable, cases, version and SDK.
When the source or cases change, the earlier image column shows `unmeasured`.
Use `sphinx_release_counts` for the installed image and
`service_fixture_counts` for the separate Service tests. See
[release measurements and limits](../projects/PREVIEW.md#released-sphinx-image)
before using this table. These checks leave publication status unchanged.
For the current run, use the [recorded CLI identity](../proof/release-target.json)
and [branch instructions](../projects/README.md#check-the-branch).
The [original CLI archive](../proof/README.md#reproduce-the-earlier-cli-check)
is for reproducing the earlier listener comparison only.

A nonzero exit reports the failing stage and next action. Restore matching
inputs before relying on the report.

## Local scope

Use the [project index](../projects/INDEX.md) to check the cases for each
module. The [branch checks](../proof/branch-checks.json) include the
[Airflow run note cases](verification/request-compatibility.md#airflow-run-notes).
For current counts, run the checker on your branch. Count projects with
`local.refusal_cases` above zero separately from projects that check only
ordinary traffic. Review any proposed edits in the test file.

The [private release examples](../projects/README.md#optional-private-packaging)
put holds, pass-through-only coverage and known ordinary refusals first in
both `summary` and `limitations`. Check both when adapting a manifest.
The preview shows up to 320 characters of the summary. A missing warning
does not establish release eligibility.

For an existing release, [verify the Runtime by version UUID](../projects/README.md#download-a-runtime-by-version).
Record a missing software search result separately from a failed download.
Neither a matching download nor a search result establishes protection on
your listener.

`local.project_actions` lists choices in the project. Confirm the listener
permits the action before installation. `local.edit_cases` counts requests
with proposed corrections. [Log4j](../projects/README.md#choose-block-or-sanitize)
requires an edit-capable CLI. On the [target image](../projects/PREVIEW.md#signed-files-on-the-target-image),
the same signed file demonstrated both Block and Sanitize. The earlier
listener run predates that project. Next.js remains held because the application
header it needs to change is outside the allowed fields.
The seven HTTP/3 modules require their own semantic producer and
have deployment holds. The Marimo guard has an authentication hold.
The Barracuda module is withdrawn. Do not deploy held or withdrawn modules.

## Release intake

The [source catalogue](../cve/README.md) lists 1461 entries. Read `inventory`
on each advisory and `inventory_counts` for the totals in the current selection.

| Inventory | Pending qualification | Held | Selection |
| --- | ---: | ---: | --- |
| [migration](epatch-migration.csv) | 287 | 13 | Original 300, included by `--all` |
| [supplemental](epatch-supplement.csv) | 1154 | 7 | Select each advisory explicitly |

The [1149 additional projects](case-studies/README.md#http1-operation-controls-under-review) are pending in the supplemental inventory.
Each control can interrupt legitimate requests. Check the application route
and ordinary traffic before testing a signed file on the target listener.
CVE-2023-40784 uses supplementary product and version data. The primary record
for CVE-2023-2245 leaves the vendor unspecified. Confirm both targets before
qualification.

PyJWT remains pending for Registry qualification. The
[signed file on the target listener](../projects/PREVIEW.md#signed-files-on-the-target-image)
used a disposable test publisher. For pending local projects, `next_action`
points to the first unresolved check. Review the other warnings too. Ordinary
traffic alone cannot demonstrate a refusal or an edit.

For a project with synthetic route samples, compare `local.route_samples`
with `local.route_listener_overlap`. Run
`python3 -B scripts/check-patches.py --advisory CVE-2020-11978` for an
example. A route sample can be refused in the emulator without ever
reaching a listener. Check whether your application accepts the original
request in isolation before interpreting the refusal. Keep these samples
separate from the [ordinary requests](verification/request-compatibility.md#ordinary-refusals)
and the project's reviewed protection cases.

For public distribution, [verify the publisher](../skills/eden-patch-publish/SKILL.md#identify-the-publisher-and-software)
with `eden patch whoami --public`. If it returns HTTP 401, use `eden patch login`
and select the publishing organization, then check again. Confirm the
organization, audience and credited author before signing. The offline
checker never reads a login or contacts the Registry.

For an eligible signed Runtime, retain the exact `release.epatch`, `source.tar`
and `targets.json` together with the independent key pins and the activation
receipt for that release. Check the public preview with `eden patch publish --dry-run`
using the [full upload arguments](../skills/eden-patch-publish/SKILL.md).
A change to the publisher, disclosure, source commit or targets requires
a fresh comparison. Keep the ledger pending until qualification is complete.
The seven HTTP/3 additions retain their individual deployment holds. An
unlisted source still reports `inventory: null` and `needs_intake` until a
maintainer reviews its source and adds it to a pinned inventory. The checker
does not assign a tier, verify a signature or authorize an installation.

For a supplemental entry, compare the advisory directory, module hash,
project tree when present, and SDK against the reviewed Git revision.
The CLI project lives outside the advisory folder. A change to its code,
release inputs or test cases needs review before reuse. Keep the original
migration snapshot and its release journals intact.

The [inventory checker](../scripts/check-epatch-inventory.py) preserves
the original ledger pins. For each update in `REVIEWED_PROJECTS` it checks
the complete project tree and exactly which files changed since intake.
Three projects add a pass-through warning in `epatch.example.toml`.
The [Starlette project](../projects/starlette-host-header-validation-guard/)
changes only `README.md` and `vectors.json` from intake. Its example
declaration matches the original. Both the checkout and any release commit
must match the reviewed project.

Review the [release requirements](epatch-standard.md), including exact
source, Runtime, artifact, applicable proof and publisher identities.
Use the [batch procedure](epatch-batch-release.md) only for an approved
ledger group. An eligible signed Runtime without Lean has a separate
[offline recovery check](epatch-batch-release.md#recover-a-signed-runtime-without-lean).
It requires both signatures, the approved row and an independent download.
