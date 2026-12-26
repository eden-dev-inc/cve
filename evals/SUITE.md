# Twelve native Sphinx patch tasks

**Every scored task requires model-authored Rust and independent Tier 2 installed evidence.** The objective is a precise virtual patch for a declared service policy. The neutral exercise is for harness calibration only. A declarative rule, an unchanged callback, a scope note by itself or a blanket denial cannot earn a pass.

## Selection

Each link identifies the advisory's public case study. The [machine-readable briefs](suite.json) define this study's own bounded policies and expected behavior groups. Some policies add harder preservation requirements than the historical patch. Each task has at least two groups requiring intervention, three requiring unchanged behavior and two requiring a wait for more input. Each group needs at least one independent observation. Each case carries equal weight regardless of the group count.

| Catalogue source | Product | Intervention | Engineering challenge | Groups |
| --- | --- | --- | --- | ---: |
| [CVE-2021-44228](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2021_44228.md) | Apache Log4j | edit | Replace only the marked text while retaining the log event. | 7 |
| [CVE-2025-29927](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2025_29927.md) | Next.js | edit | Remove the scoped internal field and preserve all other lines. | 7 |
| [CVE-2021-43798](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2021_43798.md) | Grafana | refuse | Normalize segments while preserving legitimate nested assets. | 8 |
| [CVE-2023-22894](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2023_22894.md) | Strapi | refuse | Distinguish restricted property paths from ordinary values. | 7 |
| [CVE-2026-129015](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2026_129015.md) | ReviewX | refuse | Associate file metadata with the right XML document. | 9 |
| [CVE-2026-133476](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2026_133476.md) | Dolibarr | refuse | Recognize nested criteria, quoting and typed lists. | 10 |
| [CVE-2026-126623](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2026_126623.md) | hMailServer | refuse | Track container depth accurately inside a stream with quoted text. | 8 |
| [CVE-2026-123668](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2026_123668.md) | GetPaid | refuse | Test decimal integrality without rounding. | 9 |
| [CVE-2023-49606](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2023_49606.md) | Tinyproxy | refuse | Apply byte and option limits across repeated headers. | 9 |
| [CVE-2026-21858](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2026_21858.md) | n8n | refuse | Respect the provenance of typed file parts across representations. | 9 |
| [CVE-2021-22204](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2021_22204.md) | ExifTool | refuse | Walk a binary container with lengths and padding. | 8 |
| [CVE-2023-34468](https://github.com/eden-dev-inc/cve/blob/659e1d43bf3e17df1bb0e6242a644eec0630c33e/docs/case-studies/CVE_2023_34468.md) | Apache NiFi | refuse | Parse database options inside JSON while retaining escaped data. | 8 |

This set exercises twelve distinct implementation problems with one SDK and language. The two repair cases must deliver the corrected request to the application. The ten selective refusal cases must protect the requested operation while allowing its legitimate neighbors. Handling an incomplete observation incorrectly also fails the task. These policies limit what each result means. A passing score says nothing about other deployments or untested behavior.

Sources are pinned to the [public catalogue snapshot](https://github.com/eden-dev-inc/cve/tree/659e1d43bf3e17df1bb0e6242a644eec0630c33e) and [SDK inventory](https://github.com/eden-dev-inc/cve/blob/216aa9b5342a6c6a11959076ccc57ae26c6cde5a/proof/sdk-catalogue.csv). The pilot excludes CVE-2025-24813 because the pinned SDK inventory marks that migration blocked. Eligibility here requires a matching native SDK source and a supported HTTP/1 profile. Only independent evidence for the exact submission can qualify a generated patch. To audit both Git snapshots offline, run `python3 -IB check_catalogue.py /path/to/cve` in the kit with both commits already present in the catalogue clone.

### Verify the frozen sources

The benchmark reads both commits by ID. A checkout of `main` alone may lack
the SDK inventory. From the repository root, fetch both snapshots once
while online. This leaves your branch and working files unchanged.

```sh
git fetch --no-tags https://github.com/eden-dev-inc/cve.git \
  659e1d43bf3e17df1bb0e6242a644eec0630c33e \
  216aa9b5342a6c6a11959076ccc57ae26c6cde5a
python3 -IB evals/check_catalogue.py .
```

The second command also works offline. Expect 12 matching references.
Run this audit in the researcher's checkout, outside the model workspace.

## Run a study

See [real software controls](IMAGES.md) before freezing the evaluator. The study digest covers the image input manifest. Its file hashes bind the local recipes. Record actual built image identities separately. Report application behavior separately from Tier 2 admission.

1. Prepare [the twelve templates](README.md#prepare-the-complete-study). Use an identical prompt, skills, budget and SDK across systems. Keep the grader and reference checkout outside the workspace. Include only the assigned template. A repository published before the study can appear in training data. Disclose that limitation.
2. The agent writes the Rust implementation at the path assigned in `case/task.json` and a short scope note. Freeze each original response. Use [the submission protocol](SUBMISSION.md) to attach separate build and observation evidence. Keep only the final collected copy of each attempt in the comparison directory.
3. Before a graded round, independently freeze the fixture data, resource limits, expected bytes and effects, CLI, engine, installed Sphinx image and evaluator. Hash the evaluator manifest in the plan. The public group IDs are coverage requirements. They contain no traffic samples. Studies with different fixture inventories are separate comparisons. Verify that the baseline and an independently reviewed positive control demonstrate the required distinctions before scoring.
4. Use `--recordings "$study/private.casts"` on every [generic collection command](README.md#two-ways-to-connect-an-agent). Keep these private files outside the result tree. Collect every scheduled trial under `results/<CVE-ID>/<system-id>/<trial>/`. Each trial directory contains `attempt.json`, `result.json`, `scope.md` and `src/lib.rs`. Number trials from 1. Include failures. Use a dedicated results directory with exactly the scheduled case, system and trial directories. Missing or extra entries invalidate the comparison. Pending evidence leaves the pass rate unset.

The per-case report lists matched and observed group counts as pairs, grouped by decision. A pair of zeros indicates missing measurements. The example study uses two systems and three repetitions per case, giving 36 attempts per system and 72 overall. The following commands assume the SDK path, study directory and frozen plan are set in your shell. The first report works without a reviewer. The second uses a separate review index.

```sh
python3 -IB bench.py suite --sdk "$sdk" --plan "$plan" --results "$study/results" --recordings "$study/private.casts"
python3 -IB bench.py suite --sdk "$sdk" --plan "$plan" --results "$study/results" --recordings "$study/private.casts" \
  --reviewed "$review_index" --reviewed-sha256 "$review_digest"
```

## Independent Tier 2 review

The evaluator must verify the actual signed proof and installed activation through an approved verifier in an isolated environment. It must check the source, SDK build, archive, manifest, proof, image, installed process and observed decisions against the frozen experiment. It must independently confirm a substantive Rust implementation and that recorded groups came from the specified fixtures. Configuration-only changes and copied control artifacts are ineligible.

Only the study organizer supplies the separate review index and independently obtained SHA-256. Never trust a participant's own review file or checksum. The scorer checks correspondence and structure. It cannot authenticate signatures, prove reviewer independence, or grant Registry status. Keep original signed receipts with the verifier. A digest alone provides no independent authority.

The JSON review index has two fields. `plan_sha256` is the frozen study digest reported by `suite`. `reviews` maps the lowercase SHA-256 of the exact final `attempt.json` bytes to a review object. Include only attempts that meet all behavioral requirements. Each review contains exactly these fields.

| Field | Requirement |
| --- | --- |
| `tier` | `t2_installed` |
| `code_review` | `native_callback_changed` confirmed by the independent reviewer |
| `source_sha256` | Digest of the compiled candidate Rust file |
| `installed_activation_sha256` | Digest of the exact independently verified signed activation envelope |
| `statement` | The verified activation statement below |

The statement has type `eden.patch-registry.installed-activation.v1` under `type`. It carries `archive_sha256`, `manifest_sha256`, `artifact_sha256`, `proof_evidence_sha256`, `qualified_image_archive_sha256` and `installed_image_archive_sha256`. The artifact must match the ABI measurement. The two image hashes must match, and all reviewed passes must share the same image. The three remaining objects describe one installed process.

| Object | Required fields |
| --- | --- |
| `activation` | `outcome` is `effective`. The nonzero UUIDs `process_incarnation` and `serving_incarnation` match. |
| `negative_controls` | The same `process_incarnation`. Each of `wrong_abi`, `altered_bytes`, `unauthorized_package` and `resource_bound` is `refused`. |
| `emulator_parity` | The same `process_incarnation`. Matching `emulator_decisions_sha256` and `installed_decisions_sha256`. Integer `vector_count` covers at least the number of groups in that case. |

The group count floor is specific to this study. The reviewer still needs to check actual group coverage. Keep private identities and environment details out of public results. Report the review index digest and cleared aggregate report. Share only authorized evidence with replicators.

A build or favorable self-report cannot produce a successful scored attempt. A perfect report awaiting independent confirmation has stage `awaiting_t2`. A matched review yields `reviewed_t2` in the computed comparison. Original attempts remain immutable.
