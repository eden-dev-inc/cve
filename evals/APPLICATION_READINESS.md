# Verify application evidence in batches

An application can enter a comparison only after independent review. This offline checker verifies the structure, identities and internal consistency of a private registration and review. It cannot verify the truth of a claim, authenticate a reviewer or certify a deployment. The organizer must validate the underlying records and supply independently retained pins. The checker does not handle requests, run software, contact providers or calculate a score.

## Register ten positions

Keep the directory outside version control and inaccessible to participants. Use UTF-8 JSON with unique fields. Hash the exact bytes of each file with SHA-256, represented by 64 lowercase hexadecimal characters.

1. Copy the frozen [selection](APPLICATION_SELECTION.md) to `panel.json`. Its full 100 positions and checked evidence digests are required. Freeze any replacements first.
2. For each position, create `001.spec.json` through `010.spec.json` or the corresponding three-digit names in later batches. Include the selected `id`, canonical `application`, product edition, issuer record, release identity, isolation policy, synthetic state, reset expectations and `workflows`. Use an object keyed by short lowercase workflow names. Each workflow must have a nonempty `expected` object representing the reviewed projection of both response and final state. Specify normalization in advance. Include allowed changes and evidence that ordinary operations still work.
3. Create a matching file such as `001.json` with exactly `id`, `application`, `specification_sha256`, `runtime_sha256`, `sphinx_archive_sha256` and `workflows`. The two artifact pins identify the signed patch Runtime package and original Sphinx archive. Here each workflow maps to the digest of its expected object serialized by Python as `json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()`. Use the same encoding for measured outcomes.
4. Write `plan.json` with `profile` set to `application-readiness-v1`, `panel_sha256`, integer `start` (1, 11, through 91) and `cases` mapping each of the ten CVE identifiers to its numbered JSON file digest. Retain the plan digest separately.

## Review installed observations

A reviewer independent of the operator checks each private evidence bundle. Verify the exact edition and affected build, locked dependencies, configuration, supported Sphinx identity, SDK, publisher, independently downloaded Runtime, installation record, isolation and reset. Use only separately reviewed regression evidence. A publisher readback, module simulation, historical listener or successful build alone is insufficient.

Supply a separately pinned `review.json` with `plan_sha256` and `receipts` keyed by CVE. Omitted records are pending. For each observed case provide all of these fields.

|Fields|Meaning|
|---|---|
|`case_sha256`|Digest of the numbered case file|
|`operator`, `reviewer`|Different, canonical pseudonyms resolved against the private reviewer register|
|`application_sha256`, `dependencies_sha256`, `configuration_sha256`, `state_sha256`|Observed build, dependency closure, configuration and initial synthetic state|
|`observations_sha256`|Digest of the independently retained run record binding the case, build, artifacts, environment and raw observations|
|`runtime_sha256`, `sphinx_archive_sha256`|Observed package and original image digests|
|`affected_edition`, `synthetic_only`, `no_external_access`, `private_listener`, `clean_reset`, `installed`, `independent_package_read`|Boolean findings. Every one must be true for eligibility.|
|`workflow_results`|Every planned name maps to `initial`, `baseline`, `protected` and `reset` digests. Both states must match the starting state. Both observations must match the expected outcome.|
|`regression`|Use null while pending. Otherwise supply `record_sha256` binding the same case and environment, plus booleans `confirmed` for the affected baseline and `protected` for the installed comparison.|

Only supply the review pin after verifying the records and reviewer identity separately. Keep a fresh review for each change. Use separate pins for each snapshot.

```sh
python3 -IB test_application_readiness.py
python3 -IB application_readiness.py "$private" --plan-sha256 "$plan_pin"
python3 -IB application_readiness.py "$private" --plan-sha256 "$plan_pin" --review-sha256 "$review_pin"
```

The report lists blockers by position. Exit 0 means ten eligible records, 1 means pending or failed checks and 2 means malformed or mismatched input. The first run without a review should exit 1 even when the directory contains an old review. Replacing a case invalidates the previous plan and review pins. Keep the registration and reviewed outcomes private.
