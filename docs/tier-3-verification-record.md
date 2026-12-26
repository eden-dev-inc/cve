# Tier 3 verification record for a Sphinx patch

The [PyJWT example](verify-pyjwt.md) has isolated listener results. Its
signed Tier 3 qualification and public Registry readback remain pending.

Attach one completed copy to each immutable package version. A reviewer should be able to start in a fresh environment, repeat the documented steps and compare their results with the release. Keep the original evidence immutable. Link each item to a public, redacted receipt or a documented independent verification route. Mark missing items pending and state what is missing. Do not publish raw traffic or sensitive operator inputs.

## What was tested

| Field | Fill in for this version |
| --- | --- |
| Advisory and protection boundary | Advisory ID, affected product and versions actually exercised, channel and protocol, limitations, normal behavior that must continue |
| Package | Publisher name and namespace, exact package name and version, immutable Registry version UUID, Registry evidence tier |
| Source | Permanent repository link, full Git commit, path, source and SDK archive digests |
| Tools | OS, architecture, branch, exact CLI build and binary digest, compiler, target and trusted toolchain receipt. Include Lean and leanchecker versions if used. |
| Artifacts | SHA-256 and length for ELF, source, Runtime, manifest, build inputs, optional proof and final downloadable bundle. Include the ABI and native manifest version separately. |
| Authority | Patch Contract digest, signer fingerprints and independent public trust source for each verification step |
| Environment | Approved Sphinx release and installation form, actual archive digest and installed image identity, fixture and software versions, baseline and patched setup, resource limits |
| Run history | Time in UTC, unique run count, distinct runner count and independent reviewer result. Mark whether the observations were freshly measured or replayed. |

## Procedure another researcher can repeat

1. Link the exact checkout and verified dependencies. State the minimal prerequisites, expected runtime, offline steps and which checks need an isolated operator or authenticated reader.
2. Include the commands exactly as run from a clean directory, with the working directory, required files and the origin of each trust pin. Replace only private values with named inputs and describe how authorized reviewers obtain them. Provide a public verification route for the remaining steps.
3. Record the artifact digest from a clean rebuild and whether it matched. If using Lean, list the model claims, their assumptions and the parts of the compiled behavior outside those claims. Otherwise record that no Lean evidence was supplied.
4. Run the frozen emulator fixtures. Record expected and observed decisions, coverage, counts and digest. Keep test inputs in their approved environment. Explain how to verify the evidence without sending traffic.
5. Record how the operator checked the signed installed activation on the matching image and process. Verify the wrong ABI, altered package, unauthorized package and resource bound controls. Record installed and emulator decision counts and digests, including any divergence.
6. Document the approved isolated before and after comparison. Include the configuration, exact fixture version, expected observable change, unchanged ordinary traffic, the signed evidence links and a reset procedure. Separate the customer software version from the Sphinx image version. Repeating the emulator alone does not establish Tier 3.
7. Authenticate the complete pack and separate runner attestation. Match the bundle and activation to the release. Verify each observation digest and reconcile the counts. Distinguish a measured zero from an unavailable measurement.
8. Pull by immutable UUID, compare length and digest to the independently approved bundle, verify the release locally, and compare both authenticated release records. Confirm the Registry reports `t3_live_origin` for this exact version. Include the observed result and the handling of mismatches.
9. Have a second reviewer follow these steps in a clean environment. Record their date and results, including any limitations and revisions of the procedure. A rerun on the original runner demonstrates repeatability. Independent reproduction needs a separate review.

## Results

For each row, include the command or approved procedure, expected value, observed value, status (pass, failed or pending) and an evidence reference with SHA-256. Leave unmeasured counts pending.

| Check | Expected | Observed | Status | Receipt |
| --- | --- | --- | --- | --- |
| Source and reproducible binary | | | | |
| Lean model and assumptions | | | | |
| Emulator decisions | | | | |
| Effective installed activation | | | | |
| Safety controls and emulator parity | | | | |
| Baseline and guarded origin observations | | | | |
| Ordinary controls | | | | |
| Signed pack and runner observations | | | | |
| Registry tier and immutable version | | | | |
| Independent download and local verification | | | | |
| Independent repeat and cleanup | | | | |

Summarize the narrowest conclusion the measurements support. Record residual limits and how to repeat the check after either the image or patch changes.
