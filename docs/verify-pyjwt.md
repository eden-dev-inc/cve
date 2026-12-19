# Verify the PyJWT guard for CVE-2026-102265

**Current result** — The CLI rebuild and emulator checks pass for the
[HTTP/1 guard](../cve/CVE-2026-102265/http-request-filter/README.md).
The existing signature covers a lab report. The candidate still needs a
Sphinx Runtime, a verified installation and a Registry release. Do not
install the lab ELF or publish a review archive as a patch.

| PyJWT | What this check establishes |
| --- | --- |
| [2.13.0](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-8wjv-2p76-3863) | The version in the original signed lab comparison. Three runs on one runner are available for inspection. |
| [2.14.0](https://pyjwt.readthedocs.io/en/stable/changelog.html) | First upstream fix. Preserve the affected version when describing the advisory. |
| [2.15.1](https://pypi.org/project/PyJWT/2.15.1/#files) | Current compatibility control for this guide. Nine ordinary inputs should pass both the emulator and local library round trips. |

## Prepare a clean checkout

Use a full clone of [the catalogue](https://github.com/eden-dev-inc/cve).
Select the revision containing this guide. Record `git rev-parse HEAD`
and run from the repository root. Use a disposable Linux amd64 environment
with Python 3.11+, Node.js 24.22.1 with ML-DSA-65 support, a linker,
binutils, Bubblewrap at `/usr/bin/bwrap` and unprivileged user namespaces.
Install the verified [Eden CLI](https://eden.dev/docs) 2.33.0 executable on
`PATH` and the `nightly-2026-09-17` rustup toolchain with the
`x86_64-unknown-linux-gnu` target. Use the actual binaries, without wrappers.

Download the [SDK 1.0.0 archive](https://raw.githubusercontent.com/eden-dev-inc/cve/eba0312286e480095bbcab0d194ebd0509911288/sdk/releases/1.0.0/eden-epatch-sdk-1.0.0.tar.gz)
and [PyJWT 2.15.1 wheel](https://files.pythonhosted.org/packages/50/ca/44de4e75f8aadc457f0634be3b542815078ded46dca30efb960edeecad6e/pyjwt-2.15.1-py3-none-any.whl)
into a separate directory. Set `INPUTS` to that directory's absolute path.
Leave the wheel uninstalled. The [checker](../scripts/test-pyjwt-compatibility.py)
compares SHA-256 before use.

| File | SHA-256 |
| --- | --- |
| `eden` | `0ef66b290b075f580b65215614f3e43e42172ef7a58cf038429e78755bdbe529` |
| `eden-epatch-sdk-1.0.0.tar.gz` | `c0189982773c404f42495eea59b6021227454815171cee808874d2ae01d45d1c` |
| `pyjwt-2.15.1-py3-none-any.whl` | `42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193` |

## Run the local check

After setup you can disconnect the network. No license, sign-in or
running server is required. Use private temporary storage, preferably RAM.

```sh
python3 -IBS scripts/test-pyjwt-compatibility.py \
  --sdk "$INPUTS/eden-epatch-sdk-1.0.0.tar.gz" \
  --wheel "$INPUTS/pyjwt-2.15.1-py3-none-any.whl"
```

1. The checker validates the catalogue entry and the existing ML-DSA-65
   lab signature. It matches captures, decisions and observations for
   three historical runs on one runner. It never sends the corpus to an origin.
2. In a temporary workspace it runs `eden patch init --offline`, copies
   the pinned source, runs `eden patch build --compile` and checks the
   6,976-byte ELF against the signed report.
3. `eden patch test` must reproduce two continues and one refusal.
   For the current control, each of three rounds checks three ordinary
   synthetic inputs in the emulator and in PyJWT separately. Values vary
   between runs. The checker reports counts and removes temporary files.

A successful run prints the following summary. On a mismatch, stop and
check the revision, toolchain and input hashes before interpreting a result.

```text
Signed lab record  3 runs on 1 runner(s), 9 decisions matched
Rebuilt ELF        d90115170919af36896044ad230f85314515d14641e11117e887d4d9fa558bb7
Emulator           3/3 signed cases, decisions cf7605ed1bc735f6c825554154627467e1cac9df54cee8699218ed434603c568
PyJWT 2.15.1       9/9 ordinary compatibility checks
Scope              Local replay only. Installed Tier 3 verification is pending.
```

To check the source model separately, put Lean 4.36.0-rc2 and
`leanchecker` in the same directory on `PATH` and run

```sh
python3 -B scripts/check-lean-proofs.py --lean-bin "$(dirname "$(command -v lean)")" --advisory CVE-2026-102265
```

Expect eight theorems with their declared assumptions. This check covers
the model. Native correspondence and installed behavior need separate evidence.

## Complete a Tier 3 verification record

**Pending for this candidate.** Use the [record template](tier-3-verification-record.md)
for a new release. Keep the [signed lab files](../cve/CVE-2026-102265/http-request-filter/evidence/README.md)
unchanged. Stop at the first missing input.

1. The release producer must supply a measured native safety descriptor
   and matching policy digest for this ELF. Validate the Runtime, source,
   ABI, Patch Contract, build inputs, proof and sealed `.epatch`. A schema
   version or publisher signature cannot establish Sphinx compatibility.
2. On an isolated qualification host, match the installed process to the
   approved Sphinx image. Use the reviewed Tier 2 workspace `PROJECT`,
   the absolute path `JOB` to the installed job outside the workspace,
   and its independently approved SHA-256. The operator runs

   ```sh
   eden patch test "$PROJECT" --installed-job "$JOB" --installed-job-sha256 "$JOB_SHA256"
   ```

3. Verify the signed `eden.patch-registry.installed-activation.v1` receipt
   against this release and image. Confirm effective activation, the same
   process throughout, ordinary controls and parity with the emulator.
   Record the rollback result and all required refusals.
4. In the authorized lab, compare the affected software before and after
   activation using the approved fixtures. Record the origin observations
   and unchanged controls. Bind the **final .epatch bytes and length**,
   qualified Sphinx image, activation and captures to a new signed pack.
   Validate its signature and the separate signed
   `eden.patch-registry.reproduction-attestation.v1` with the designated
   trust roots. Reconcile the unique runs, runners, observations and counts.
5. After Registry admission, check that the exact version reports
   `t3_live_origin`. Preserve the version ID, evidence counts and attestation.
   Have an independent reviewer repeat the steps and verify the download.

## Compare the released package

**Pending publication.** Start in an empty directory as an authorized reader.
Take the immutable `VERSION_ID`, `BUNDLE_BYTES`, `BUNDLE_SHA256`,
`PUBLISHER_NAMESPACE`, `PACKAGE_NAME` and `PACKAGE_VERSION` from the
approved release record. Obtain the trusted public key file `PROOF_DER`
and `CONTRACT_SHA256` independently. Use lowercase hex digests.

```bash
set -euo pipefail
umask 077
eden patch pull "$VERSION_ID" --architecture linux-amd64 --bundle \
  --proof-public-key "$PROOF_DER" --contract-sha256 "$CONTRACT_SHA256" \
  --output release.epatch > pull.json
test "$(stat -c %s release.epatch)" = "$BUNDLE_BYTES"
printf '%s  release.epatch\n' "$BUNDLE_SHA256" | sha256sum --check -
eden patch bundle verify release.epatch --architecture linux-amd64 \
  --proof-public-key "$PROOF_DER" --contract-sha256 "$CONTRACT_SHA256" > verified.json
python3 -IB - "$BUNDLE_SHA256" "$CONTRACT_SHA256" "$PUBLISHER_NAMESPACE" "$PACKAGE_NAME" "$PACKAGE_VERSION" <<'PY'
import json, sys
with open("pull.json") as p, open("verified.json") as v:
    remote, local = json.load(p), json.load(v)
if remote["operation"] != "patch_pull_bundle" or local["operation"] != "patch_bundle_verify":
    raise SystemExit("Unexpected file type")
release = remote["release"]
if not release or release != local["release"]:
    raise SystemExit("Release mismatch")
coords = release["coordinates"]
if [release["bundle_sha256"],release["patch_contract_sha256"],
    coords["namespace"],coords["name"],coords["version"]] != sys.argv[1:]:
    raise SystemExit("Different package, signer scope or release inputs")
print("Downloaded and locally verified release records agree")
PY
```

The custodian should also compare the downloaded bytes directly with the
sealed original. Only record a successful release after every check agrees.
Keep sensitive operator inputs, credentials and raw traffic out of public reports.
