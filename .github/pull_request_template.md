## Advisory and effect

<!-- Link the advisory. Describe protected behavior, traffic that must still work and remaining limitations. -->

## Source checks

<!-- Link each local project or state the unsupported profile and next step. -->
<!-- Record the output of eden --version, the SDK archive and manifest digests, source and artifact digests, total cases, expected refusals and runtime.status. -->
<!-- For offline HTTP/1 checks, record the seed, independent case counts, generated repeats, mismatches and missing coverage. Keep private examples out of the PR. -->
<!-- Compare the ordered decision digest and continuation/refusal counts with the recorded cases. -->
<!-- For catalogue updates, link the branch measurement, identify exclusions and note any refusals of ordinary requests. -->
<!-- Explain any missing refusal, partial-frame, edit or listener checks. Keep holds visible. -->
<!-- For a listener run, include the separate CLI and image identities, input digests, decisions, origin hit counts, worker errors and removal check. -->

<!-- Run python3 -B scripts/check-patches.py --base <comparison-commit> --advisory <ID> for each changed patch. -->
<!-- Record the patch version from the manifest, base, profile, target, source digest, intake status and next action. Identify any held or missing evidence. -->

## Evidence and release

<!-- State what you observed, the CLI/SDK versions and which checks remain pending. Bind all results to the current source and SDK. -->
<!-- For new bundles include proof sources and the reproduction record. Link optional measurements with units and scope. -->
<!-- Keep private inputs, credentials, signed URLs and generated release artifacts outside this PR. -->
