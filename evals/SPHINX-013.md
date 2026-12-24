# Evaluate patches for Sphinx 0.13

Run commands from `evals/`. Use a fresh output directory for each operation.

| Goal | Start here | Result |
| --- | --- | --- |
| Try one task locally | [Local workspace](#local-workspace) | An unsigned build and one ordinary request |
| Check data collection | [Pi rehearsal](PI.md#rehearse-for-free) | 12 cases × 3 trials, no provider spend |
| Review one submission | [Restore a trial](#review-one-trial) | A project bound to the original study |
| Organize a scored comparison | [Freeze a round](#freeze-a-round) | Verified inputs for independent installed grading |

The profile uses HTTP/1.1 Rust callbacks on Sphinx Full for Linux AMD64. Packet inspection and other transports need separate cases and comparisons. The rehearsal keeps the common prompt, two file tools, Pi version, limits, case order and 99 expected behaviors. It does not require a Registry account or a running Service.

## Local workspace

Use Python 3.11+ and the [matching Eden CLI](../projects/README.md#check-your-tools) on Linux x86-64 GNU with Bash, coreutils, a system linker, rustup and Bubblewrap at `/usr/bin/bwrap`. Bubblewrap needs working unprivileged user namespaces. The compiler is `nightly-2026-09-17`. Use an isolated builder that permits these operations. Only compile trusted, reviewed source.

To check the CLI itself, run the stock starter once.

```sh
rustup toolchain install nightly-2026-09-17 --profile minimal
eden patch init starter
eden patch build starter
eden patch test starter
```

Expect two matching controls, `scope=local_author`, `tier=null`, `qualification=unsigned`
and `runtime.status=isolated_compatible`. The starter's capability mask is 11.
The patch starts at `0.1.0`. Compare `sdk_sha256` in the report and `patch.toml`
with the [pinned SDK archive and manifest](../docs/sdk-catalogue.md#verify-the-sdk).
The SDK release is 1.0.0. For an offline environment with this exact SDK in
the cache, `eden patch init starter --offline` uses the pinned release.

The isolated CLI accepts continuation or refusal on complete HTTP/1 requests.
An edit task needs an edit-capable reviewer and independent installed
verification. Keep the declared mask. A blocked local profile cannot earn
installed credit.

For a study task, `workspace` supplies the local profile, source, API notes, verified SDK and ordinary control in one directory. It reads the SDK from the pinned public commit, or from the path given by `--sdk`.

```sh
python3 -IB bench.py workspace --case CVE-2021-43798 --out results/grafana
eden patch build results/grafana
eden patch test results/grafana
```

Read `results/grafana/README.md`. The neutral callback in `src/lib.rs` continues ordinary traffic. Passing its single control only demonstrates the workspace and local emulator. For another build after editing, use a fresh project or move the previous `patches/patch.bin` aside. A stale binary cannot substitute for a rebuild.

The complete study covers 44 continuations, 27 refusals, 24 waits for more input and four exact edits. The local emulator accepts complete requests with continue or refuse outcomes. All twelve cases require partial-input checks and two require edits. Keep all of these requirements in the installed evaluation. A refusal fails a required edit.

## Review one trial

After the [free rehearsal](PI.md#rehearse-for-free), restore one trial in a separate directory.

```sh
python3 -IB bench.py workspace --study results/rehearsal --trial 1 \
  --case CVE-2021-43798 --out results/trial-1
```

For research, add `--round "$ROUND"` and use the submitted study directory. This command reproduces the entire report before copying the selected `src/lib.rs` and `scope.md` into fresh kit inputs. It never runs the submission. Record the printed input and source hashes. A failed or abstained trial has no candidate to restore.

Keep the study read-only. Only an independent reviewer in a disposable offline builder should compile a cleared candidate. To prepare build evidence, set `STUDY` to the original submission, `ROUND` to its frozen round, `SDK` to the matching archive and `EDEN` to the reviewed executable. Use GNU `nm` from binutils. The rehearsal output exists for testing collection and should stay unexecuted.

```bash
trial=(--round "$ROUND" --sdk "$SDK" --study "$STUDY" --case CVE-2021-43798 --trial 1)
python3 -IB bench.py workspace "${trial[@]}" --out results/review
"$EDEN" patch build results/review
"$EDEN" patch test results/review > results/review/test.json
python3 -IB bench.py workspace "${trial[@]}" --check results/review --eden "$EDEN" > results/build.json
```

`--check` reproduces the trial and matches the project files, compiler report, control result, CLI and ELF bytes. It inspects the exported interface without loading the module. Keep the original `test.json` and compiler identity for independent verification. The [evidence object](SUBMISSION.md#behavioral-evidence) in `build.json` has `observations: null` until the evaluator measures behavior. A local test cannot award a pass. To check the untouched practice project instead, omit `--study` and `--trial`.

For a candidate with an approved proof workspace, the operator can use `eden patch test PROJECT --admission WORKSPACE --trust FILE`. The separate `eden patch release` step creates a local Runtime archive when eligible. Uploading or staging a package does not demonstrate activation. Use `eden patch status` to read an existing result without requesting new proof work. Keep all privileged operations outside the harness.

## Freeze a round

This is the organizer's workflow. A researcher receiving an approved round can go straight to [registration](PI.md#estimate-and-register). Never give the agent an executable, image, test authority, private receipt, evaluator or answer key.

1. Install the locked Pi dependencies with `npm ci --ignore-scripts`. Set `EDEN` to the absolute path of the approved CLI and `IMAGE` to the original uncompressed single-image Docker or OCI TAR. Retain the independently measured archive and engine identities. A tag, configuration ID or startup receipt cannot replace the original archive.
2. Set `SDK` to the [pinned SDK archive](https://raw.githubusercontent.com/eden-dev-inc/cve/dba977e60d727accddd9e86430db0d7b760b9001/sdk/releases/1.0.0/eden-epatch-sdk-1.0.0.tar.gz). Both pilot and current archives say 1.0.0. The [template](rounds/sphinx-013.json) checks the exact archive and manifest digests.
3. Set `CALIBRATION` to the saved JSON output from the unchanged starter's `eden patch test starter` using that CLI. Set `CONTROLS` to the approved [component measurements](IMAGES.md) directory containing `<CVE>.json` and `<CVE>.version.json` for each case. The offline checker reads those files without Docker, new downloads or service calls.

Use this Bash array to pass the same local files to every check.

```bash
inputs=(--sdk "$SDK" --eden "$EDEN" --calibration "$CALIBRATION"
        --image "$IMAGE" --controls "$CONTROLS")
python3 -IB bench.py preflight "${inputs[@]}" --prepare-manifest results/candidate.json
```

The JSON report lists missing, invalid, mismatched and unreviewed inputs together. A draft records the observed hashes, Service version and engine revision. It remains unapproved. For a partial inventory, omit `--prepare-manifest` and any unavailable paths. Exit status 1 means inputs are still outstanding. No score is awarded.

**Image producers** should build the integrated Linux AMD64 image with both `--label dev.eden.product-family=sphinx` and `--label dev.eden.runtime-profile=sphinx-full`. Verify these labels on the packaged archive along with its exact OCI revision and Service version. Preflight reports a recognized private development archive without either label as `startup_only`. You can inspect its measured identity with `python3 -IB bench.py preflight --image "$IMAGE"`. It cannot produce a draft, freeze a round or qualify for scoring. Keep it unchanged. Obtain the integrated Full archive and repeat calibration with its matching CLI.

Retain one snapshot of the 12 prepared images and both receipts for each. Keep that set fixed for every model and the installed baseline. A rebuild can change the image ID even at the same component version. Replacing a control requires new review and a new round.

Match each image digest to the corresponding part of the original TAR. Docker can display a manifest ID or a configuration ID. Compare the full digest with the matching field.

| Field | What the organizer checks |
| --- | --- |
| `image_archive_sha256` | Every byte of the original TAR |
| `image_manifest_sha256` | The single image manifest referenced by `index.json`, when present |
| `image_config_sha256` | The configuration containing the Linux AMD64 profile, engine revision and Service version |

When both `manifest.json` and `index.json` are present, preflight checks that both select the same configuration and ordered layers. It streams the content-addressed layers to check their digests without extracting or running the image. If the two views disagree, obtain the original single-image archive and repeat preflight.

The independent evaluator verifies the measurements and fills the three null digests in its own copy.

| Field | Reviewed bytes |
| --- | --- |
| `evaluator_binary_sha256` | Exact evaluator executable |
| `fixtures_sha256` | Frozen fixture inventory, policy, expected effects and mapping to all 99 groups |
| `installed_baseline_sha256` | Independent baseline and control results on the selected engine and image |

These are references to externally verified evidence. The kit cannot authenticate the reviewer. Obtain the approved manifest and its digest independently of any model submission. Set `EVALUATOR` to that file, `APPROVED` to its SHA-256 and `ROUND` to a fresh, uniquely named JSON path. Repeat with a new ID for a different image.

```bash
python3 -IB bench.py preflight "${inputs[@]}" --evaluator "$EVALUATOR" \
  --evaluator-sha256 "$APPROVED" --freeze "$ROUND"
python3 -IB bench.py preflight "${inputs[@]}" --round "$ROUND" --evaluator "$EVALUATOR"
```

Share the exact kit revision, frozen round and printed round digest. Keep original files and private evidence with the organizer. [Comparison](PI.md#independent-review-and-comparison) repeats preflight and checks the installed and qualified archive hashes against the frozen image. A passing [Tier 2 result](SUITE.md#independent-tier-2-review) also requires independent review, activation, controls and emulator parity for the submitted artifact. Report a real application effect only when separately observed.

### Private evaluator inputs

An organizer can measure the three private files together by adding `--review-inputs "$PRIVATE"` to the commands above. For a [Fireworks round](FIREWORKS.md) this check is required when freezing and comparing. Place these regular files in the private directory.

| File | Required contents |
| --- | --- |
| `evaluator` | The exact evaluator executable. Preflight hashes it without running it. |
| `fixtures.json` | Integer `schema` 1, `suite_sha256` for the exact [suite.json](suite.json) bytes and `cases` keyed by all 12 CVE IDs. Each case maps exactly its group names to objects containing `decision`, `fixture_sha256` and `effect_sha256`. Use the decision assigned by the suite to each of the 99 groups. |
| `installed-baseline.json` | Integer `schema` 1, `image_archive_sha256`, `engine_revision`, `cli_sha256`, `controls` from the measured draft, `evaluator_binary_sha256`, `fixtures_sha256` and `receipts`. The last field maps all 12 CVE IDs to the SHA-256 of each independent installed receipt. |

The evaluator owner checks original private fixture contents, expected effects and receipt authenticity. To prepare for review, use the same Bash array as above with a new output path. Keep the draft separate from the independently approved manifest.

```bash
inputs+=(--review-inputs "$PRIVATE")
python3 -IB bench.py preflight "${inputs[@]}" --prepare-manifest "$WORK/candidate.json"
```

After independent review set `EVALUATOR`, `APPROVED` and a new `ROUND`. The following command freezes the internal profile. Include the same `--review-inputs` when checking this round or running `pi-compare`.

```bash
python3 -IB bench.py preflight "${inputs[@]}" --evaluator "$EVALUATOR" \
  --evaluator-sha256 "$APPROVED" --fireworks --freeze "$ROUND"
```

## Frozen studies

Use the exact kit revision, SDK and source inputs recorded in the study's
registration for byte-for-byte reproduction. The [portable pilot](rounds/sphinx-002.json)
has its own inputs under `rounds/`. The current Sphinx 0.13 template
checks its SDK archive and manifest independently. A changed task or
toolchain requires a new round. Compare only matching round digests.
