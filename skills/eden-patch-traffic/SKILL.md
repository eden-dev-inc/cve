---
name: eden-patch-traffic
description: Generate and replay synthetic HTTP/1 traffic for offline Eden patch tests and pre-publication fuzz checks. Check ordinary requests, valid lookalikes, expected refusals and exact body edits in the CLI emulator.
---

# Test a patch with synthetic traffic

[Check your tools](../../projects/README.md#check-your-tools) and follow the
[Linux setup](../../projects/README.md#try-the-pyjwt-example). Work in a trusted
checkout with a local HTTP/1 author project. Use fictional data only. Keep
requests in the emulator. Skip network targets, real traffic, credentials and
private benchmark inputs. This procedure stops before signing or publication.

## Set expectations first

Read the module's stated scope and the application's documented behavior
before inspecting the module's output. For each behavior, write an ordinary
example, a similar valid example and an inert example that needs intervention.
Use an independent reviewer or application specification to decide the result.
For instance, a fictional service with an inclusive 20-character title limit
should accept 8 and 20 characters. The contract determines whether a title
of 21 characters needs refusal or correction. If it requires truncation, expect
a deletion of the last character and check the shortened title too. Count
characters as the service specifies and edit offsets in bytes. Never infer
the limit or answer from the patch. Omit uncertain cases and name the gap.

Use the project's reviewed `vectors.json`. Put extra families in a separate
private file in the [same format](../../projects/README.md#maintain-the-catalogue).
Keep at least one valid request in each file. Keep the extra cases distinct
from the project cases. For an editor, include an edit in the project first.
Write original UTF-8 byte spans and the exact replacement. Check that the
corrected example continues unchanged as a separate case when applicable.
A refusal in an earlier observation alone cannot define correctness.

Keep development examples and fresh review families separate. Freeze the
review file and seed before evaluating the final source. Compare revisions
with identical inputs. If a review failure guides a fix, retain it for
regression testing and set aside new review families for the next check.

## Run from the repository root

Confirm that the application and patch ignore the optional `X-Example-Trace`
field. If it carries semantics, stick to the [original cases](../eden-patch-quickstart/SKILL.md)
and report the limitation. Choose a seed for repeatability.

```sh
project=projects/pyjwt-deeply-nested-token-header-guard
python3 -B scripts/measure-projects.py --traffic "$project" --seed 42
```

For a trusted local project, substitute its directory. Add `--controls "$file"`
for independent review cases. Use an unsigned 64-bit seed. The command
tests a temporary build. Each file
runs unchanged, then with short and long synthetic trace values. Method,
target, existing fields and body stay fixed. Expected edit positions move by
the inserted byte count. A variation tests the same expectation again.

## Generate a JSON review set

For a JSON POST policy, write a private file with a local path and three
lists of nonempty objects. Pick `ordinary` examples the service accepts.
Use `lookalike` for valid records that resemble restricted inputs.
Both must continue. Choose `refuse` examples the written policy rejects.
Vary one relevant property at a time. Include values on either side of a
documented boundary where it applies. Keep a separate set for final review.

Follow [the worked example](../../projects/README.md#generate-json-examples).
Pass `--json-families "$file"` instead of `--controls`. Use this only when
the test host and JSON whitespace have no effect on the application.
For other methods, path formats, specific number spellings or edits, use
the exact frames in `--controls`. Never turn an edit expectation into a
refusal just to use the generator.

## Decide what to report

- For JSON, use `json_families.examples` for counts by group and keep
  `input_sha256` with your frozen file. Each object produces six checks.
  Count it once. The generator varies layout and the two trace values.
- Count original and supplementary examples once. Report generated repeats
  separately. Keep the JSON with the source revision and the reason for each
  expectation. Do not copy request bodies or private logs into the review.
- If the command stops, record the batch and seed. Check refusals of valid traffic,
  missed interventions and incorrect edits separately. Recheck the contract
  before changing any case. Keep disputed results out of release claims.
- A successful run with only continuations returns `preservation_only` and
  exits 2. An editor can stop earlier if its project lacks an edit case.
  Add the first exact edit to the project itself before using `--controls`.
  `preservation_and_intervention` describes the matched examples only. Check
  that every **claimed** action has a corresponding case.
- Report partial requests and other protocols as untested here. This check
  grants no tier, Lean result, listener qualification or approval. For
  [listener verification](../eden-sphinx-remediation/SKILL.md), check receiver
  bytes and delivery counts in each supported mode. Respect all existing
  [release holds](../eden-patch-publish/SKILL.md).
