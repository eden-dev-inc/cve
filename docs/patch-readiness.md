# Check a patch before you build

Use Git and Python 3.11 or later in a full checkout. No account, Eden
installation, compiler or network connection is needed for the check.

```sh
python3 -B scripts/check-patches.py --advisory CVE-2026-102265
```

The PyJWT entry has a [local project](../projects/pyjwt-deeply-nested-token-header-guard/).
The historical release planner has no intake row for this
advisory. Ask the release maintainer to review the advisory, target and
prepared source digest. Do not copy another entry's evidence.

## Before a pull request

Use the commit where your branch diverged from its target. Replace
`origin/main` if the PR targets another branch. The command compares
the files on disk with that base, including uncommitted additions.

```sh
base=$(git merge-base HEAD origin/main) &&
python3 -B scripts/check-patches.py --base "$base"
```

CI uses the first parent of GitHub's merge checkout as the comparison base.
Omitting `--base` skips classification of new entries. New advisory READMEs
trigger the [public contribution requirements](../CONTRIBUTING.md), including
the Lean source pair and Tier 3 reproduction files. These requirements
are separate from local compilation and Registry permissions.

A full clone already has the historical source. In a shallow checkout, fetch
the comparison base and the pinned source while online. CI performs this
setup before the offline check.

```sh
source_commit=$(python3 -B scripts/check-epatch-inventory.py --source-commit) &&
git fetch --no-tags --depth=1 origin "$source_commit"
```

## Read the result

`local` describes the CLI 2.38.0 project separately from the recorded
producer. Check `local.path`, `local.cases`, `local.refusal_cases` and
`local.historical_status`. A zero refusal count means these examples only
cover preservation. A passing source check never executes the callback.

`local.preview` describes the [recorded Sphinx 0.13 check](../projects/PREVIEW.md).
`listener` means the exact project ran on the test listener. `compile_only`
means the unsigned binary passed inspection without being loaded.
`unmeasured` means the current inputs have no matching observation. Compare
the source, SDK, executable and cases before drawing any conclusion about
coverage. `local.preview_artifact_sha256` gives the matching executable
digest or `null` for unmeasured inputs. `preview_counts` summarizes the
selected entries.

| Local status | Next step |
| --- | --- |
| `local` | Use [the checked-in project](../projects/README.md). Review prior failures, coverage limits and release holds. |
| `edits` | Check the resulting request and failure behavior with an edit-capable host. |
| `http3` | Use the HTTP/3 producer and semantic controls. Read the specific guard hold. |
| `guard_hold` | Resolve the missing runtime behavior documented in the advisory. |
| `withdrawn` | Obtain an independently reviewed replacement before offering a local project. |

`local_version` identifies the project kit. `local_sdk_archive_sha256`
identifies its SDK. The existing `sdk_archive_sha256` and `profile` fields
retain the historical producer identity. Match digests even when SDK
version strings coincide.

`--advisory` filters the report after the repository checks. Omitting it
shows totals. Add `--json` to get every selected record, keyed by CVE or
GHSA. The check reads the same SDK index, generated layouts, ledger,
bundle and Lean source bindings used in CI. It never executes submitted
patches or benchmarks.

`guard_source` identifies an explicit SDK replacement or a source prepared
from the original adapter. Check `guard_hold` before interpreting intake.
A nonempty reason rules out deployment even when an offline build succeeds.
A null reason still requires target checks, proof admission and readback.
The `intake` value describes the historical ledger separately.

| Intake | Next step |
| --- | --- |
| `needs_intake` | Request separate intake. The historical planner cannot select this ID. |
| `held` | Read `note` and resolve the specific hold. |
| `awaiting_qualification` | Review target identity and qualify the exact candidate. |
| `missing_inputs` | Use the [private planner](epatch-batch-release.md) to check signed inputs and trust. |
| `reconciliation_required` | Reconcile the earlier attempt with the Registry before retrying. |
| `already_published` | Compare version and digest. The record belongs to an earlier release. |

`eden.catalogue.readiness.v1` reports `ok` for source consistency only.
An exit code of 0 can include holds. A validation error returns 1 with
`stage`, `error` and `next_action` instead of partial results. Bad command
syntax returns 2. The report includes SDK and prepared source digests,
package schema, target, ABI, profile and proposed version. A null base
means new-entry checks were unavailable. Historical proof bindings and
timings refer to earlier sources. An empty timing list means no supported
record was found. No build, proof replay, installation or Registry request
is implied.

## What happens next

1. Pick a [publication path](epatch-standard.md#publication-and-evidence-tiers)
   before requesting a signature. An independent researcher or research
   organization needs verified proof. Eligible publishers can defer proof or
   publish a signed Runtime TAR without Lean. Only a verified proof bundle
   has a downloadable `.epatch`.
2. [Prepare one SDK project](sdk-catalogue.md#build-unsigned-modules).
   Check `eden --version` and `eden patch --help`. The release examples use
   CLI 2.22.6. Use `eden patch build PROJECT --compile` for the HTTP/1
   callback. The seven HTTP/3 projects need their own release producer.
3. Keep the verified SDK archive and pinned compiler locally. Reuse build
   results only with matching prepared source, SDK, dependency lock,
   compiler, target, flags and profile. Recheck artifact digests. Keep
   publisher state and signatures out of shared caches.
4. If useful, run the [benchmark example](examples/criterion/README.md).
   Use [the Pi evaluation](../evals/README.md) for model comparisons only.
   Normal contributions require no paid model runs.
5. Use the [publisher checklist](../skills/eden-patch-publish/SKILL.md)
   after independent review. Keep the immutable version receipt and verify
   downloaded bytes before recording publication.
