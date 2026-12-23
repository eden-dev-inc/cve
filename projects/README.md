# Run a patch from this checkout

Use the [project index](INDEX.md) to find a CVE or GHSA. Each linked folder contains the module source, expected decisions and a reference to the same pinned SDK. Local testing requires neither sign-in nor a Sphinx license.

Use the **Eden CLI 2.38.2 preview** on Linux x86-64 GNU. Listener checks require the matching Sphinx 0.13 preview with Service 1.176.1. Check `eden --version` and `eden patch install --help`. These are preview instructions, with no change to the published installer or Registry releases.

See the [recorded CLI results](../proof/local-checks-2.38.2.csv) and
[exact test inputs](../proof/preview-2.38.2.json). A CLI pass checks only the
specified local cases. The [private listener comparison](PREVIEW.md) records shadow and enforcement
results for all 301 projects, with a separate signed-file check for PyJWT.

## Try the PyJWT example

Start from a trusted Git checkout that preserves symbolic links. Keep the `projects/sdk` directory next to the module folders. You need Bash, GNU coreutils, a system linker and rustup. The emulator also needs Bubblewrap at `/usr/bin/bwrap` and unprivileged user namespaces. Use an isolated Linux development environment that supports them.

Run the toolchain installation once while connected. Skip it if the exact toolchain is already installed. If the build reports `rustup: command not found` even though your shell finds it, check where rustup is installed. The CLI looks in `/usr/bin`, `/bin`, `$CARGO_HOME/bin` and `$HOME/.cargo/bin`. For a custom Rust installation, set `CARGO_HOME` to the absolute path of the directory containing its `bin` folder.

```sh
rustup toolchain install nightly-2026-09-17 --profile minimal
```

From the repository root, inspect [the advisory](../cve/CVE-2026-102265/README.md) and the [callback](pyjwt-deeply-nested-token-header-guard/src/lib.rs). Then run these commands offline.

```sh
eden --version
project=projects/pyjwt-deeply-nested-token-header-guard
eden patch build "$project"
eden patch test "$project"
```

The build writes an unsigned `patches/patch.bin` in the project. The test rebuilds the source, matches the bytes and checks [20 expected decisions](pyjwt-deeply-nested-token-header-guard/vectors.json) against the callback. On this revision look for the following results.

| Field | Expected |
| --- | --- |
| `cases_passed` | 20 |
| `runtime.status` | `isolated_compatible` |
| `runtime.profile` | `http1-sdk-isolated-v1` |
| `tier` | `null` |
| `sdk_sha256` | `def44899f6c666976475eadae33c494198dd44749f7cea55273e7905798dc22c` |

The five locations are a query parameter, an Authorization field, a cookie, a JSON body and a form body. Each has an ordinary example, punctuation inside quoted text and examples at depths 64 and 65. The first three must continue and the last must be refused. These inert strings exercise a module policy. They carry no usable login, and this test never calls your application. Review conservative refusals on your own traffic. Follow the [upstream advisory](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-8wjv-2p76-3863) when updating PyJWT.

For another advisory, use its project path from the index and its own expected counts. A row with zero expected refusals only checks preservation of ordinary requests. A locally passing module can have incomplete coverage or a release hold. Read its case study before use.

## Try a module on a test listener

Use an isolated, authorized Sphinx 0.13 HTTP/1 listener. Keep your application’s normal authentication in place. The following example assumes you have already connected the CLI to the Service, your test interlay is named `web`, and the patch name `pyjwt` is unused.

```sh
eden interlay patch-policy get web
eden patch install web "$project" --name pyjwt --shadow
eden interlay patch-policy get web
```

Shadow mode lets traffic through while recording what the module would decide. Send one synthetic request at a time to a dedicated test listener. After each request, repeat `eden interlay patch-policy get web` and compare the counters with your origin log. Wait for one decision before continuing. A missing observation or an increase in `errors` leaves that request inconclusive. See [the preview comparison](PREVIEW.md) for the expected results.

Check the revision and artifact digest before enforcing. On an interlay that requires a tier or Lean, provide the independently verified evidence for these exact bytes. A local pass grants neither.

```sh
eden patch promote web pyjwt
eden interlay patch-policy get web
```

After promotion, confirm the interlay revision advanced and the executable digest stayed the same. Omitting `--shadow` applies a new installation immediately. To remove the example and verify the listener again, use

```sh
eden patch remove web pyjwt --confirm
eden interlay patch-policy get web
```

## Keep the three formats straight

| Input | What consumes it |
| --- | --- |
| `projects/<module>/patch.toml` | The local CLI authoring workflow. The source is in `src/lib.rs`. |
| `projects/<module>/vectors.json` | The offline emulator. A vector is one complete HTTP/1.1 request and its expected `continue` or `refuse` decision. |
| `cve/<advisory>/http-request-filter/epatch/` | Unsigned candidate metadata and Runtime template. The native profile has separate admission requirements. |

### Which SDK do these modules use?

The [shared SDK](sdk/) exposes `eden_gateway_remediation::http1::Request` for HTTP/1.x. The host still exports `eden_http_proof_remediation_v1`. The seven HTTP/3 adapters use `http3` for decoded fields and the `eden_http3_remediation_v1` export. They require their own [compatibility build](../docs/sdk-catalogue.md#build-unsigned-modules).

Both the local `patch.toml` and the private release example pin [the public SDK archive](https://raw.githubusercontent.com/eden-dev-inc/cve/dba977e60d727accddd9e86430db0d7b760b9001/sdk/releases/1.0.0/eden-epatch-sdk-1.0.0.tar.gz). Compare these SHA-256 digests even when the version reads 1.0.0.

| File | SHA-256 |
| --- | --- |
| Archive | `def44899f6c666976475eadae33c494198dd44749f7cea55273e7905798dc22c` |
| [release.json](sdk/release.json) | `43d48745abd33d554daa66fe23a09d14897db0ccc60caa041594bb4436aee7ac` |

The current CLI requires the exact `sdk_sha256` line in `patch.toml`.
Start an independent HTTP/1 module with `eden patch init ./my-patch`.
Use `http1::Request`, review its capability mask and supply its own cases.
The patch starts at `0.1.0`. Check Registry availability and publisher policy
before selecting a release version. The SDK is [Apache-2.0](sdk/LICENSE) and the catalogue callback code is [MIT](../PATCH-LICENSE).

## Optional private packaging

Local builds and tests need no release manifest or proof bundle. The
project’s optional `epatch.example.toml` uses `http1-sdk-isolated-v1`.
The advisory’s `epatch/candidate.json` describes a separate native release
using `native-http-proof-v1`. Both share the same HTTP/1 callback and
protocol SDK. [Choose the workflow](../docs/sdk-catalogue.md#choose-the-workflow)
before preparing a release.

A directory install needs no distribution metadata. To prepare a private release for a publisher, work in a separate trusted checkout. Copy the project's `epatch.example.toml` to `epatch.toml` and supply the real publisher organization, researcher, affected component and versions. Review the name, version, scope, README, limitations and license. Keep private identifiers out of Git.

```sh
eden patch test "$project"
eden patch release "$project"
```

With complete isolated metadata the test checks packaging in memory and reports `isolated_runtime_verified`. The release writes `dist/runtime.tar` and `dist/source.tar` locally. They remain unsigned. Keep these files together and follow [publisher review](../skills/eden-patch-publish/SKILL.md) before signing or distributing. Proofs and Registry receipts apply only to their exact bytes.

For an approved isolated release, the authorized publisher signs this exact
pair and source revision. Use a private signer workspace. Keep the owner-only
ML-DSA-65 PKCS#8 DER file outside the checkout and all package directories,
with mode `0600`. Set `KEY_FILE` to its path and `KEY_ID` to the approved
publisher key UUID. Use the canonical URL of the full source commit for
`COMMIT_URL`. Choose a new statement path outside the project.

```sh
eden patch sign "$project/dist/runtime.tar" --source "$project/dist/source.tar" \
  --key-id "$KEY_ID" --key "$KEY_FILE" --source-commit "$COMMIT_URL" \
  --output "$STATEMENT"
```

Only the detached statement goes back to the packager. Keep private keys
and credentials out of Git, logs and handoffs. Obtain `PUBLISHER_PIN` from
a trusted key record independently of the returned files. Its format is
`UUID:SPKI`, with the public SPKI in unpadded base64url.

```sh
eden patch package "$project" --publisher-statement "$STATEMENT" \
  --publisher-pin "$PUBLISHER_PIN"
```

The CLI checks the pair and writes `dist/release.epatch` for local distribution.
The publisher signature identifies the signer. Deployment policy, independent
qualification and Registry publication remain separate decisions.

The [signed PyJWT example](PREVIEW.md#test-a-signed-pyjwt-file) checks
direct installation, removal, shadow decisions and promotion using the same
file. Its disposable test key granted no Registry identity. Use the approved
publisher process and an enrolled key before any Registry submission.

## If a check stops

| Symptom | Next step |
| --- | --- |
| Existing or stale `patch.bin` | Save the old artifact outside the project, then run build and test on the current source. |
| `SDK_RELEASE_MISMATCH` | Verify the CLI version, both SDK digests, the `sdk_sha256` declarations and the relative `sdk` link. Restore the project and SDK together from Git. |
| Bubblewrap or namespace failure | Choose a Linux host that supports isolated local tests. Keep the sandbox enabled. |
| HTTP 401 during a listener check | Sign in to that test Service again. Recheck the listener, patch list, revision and digest before continuing. Keep completed observations and repeat only the incomplete comparison from a known baseline. |
| Shadow counter stays flat or `errors` increases | Stop and check worker availability. Allow one decision to settle before the next request. An unchanged counter gives no evidence of the decision. |
| Unexpected decision | Compare that numbered request with the documented policy. Check the method, route, required fields and body length before changing code or expectations. |
| Native admission requested | Check which profile you selected. An explicit native package still requires native admission. Use a compatible local project for the isolated workflow. |
| Evidence required | Check the interlay's policy and provide the required evidence, or choose another authorized test interlay with a suitable policy. |
| No local folder | Read the [index](INDEX.md). Edit verification, HTTP/3 semantic inputs and withdrawn or unsuitable guards require separate work. |

See [contributing](../CONTRIBUTING.md) to update the source and its independent expectations.

## Maintain the catalogue

The following steps are for contributors. Customers can run a project as checked in.

1. Follow the [source procedure](../docs/sdk-catalogue.md#update-a-module) for source changes. Check the candidate and the [SDK index](../proof/sdk-catalogue.csv).
2. For a supported module, author `projects/<module>/vectors.json` as a UTF-8 JSON array with 1–64 cases and a total size of at most 1 MiB. Include at least one ordinary request. Include a harmless policy refusal when you can establish its expected outcome independently. Each entry has only `request` and `expected`. Use one complete HTTP/1.1 frame with CRLF line endings and a correct byte length for any body. Keep test values synthetic.
3. Record one row in [local-controls.csv](../proof/local-controls.csv) with the advisory, canonical source digest from the SDK index, the SHA-256 of the exact vectors file, a relevant repository reference and a short explanation. When either digest changes, review the cases against the new source. Never infer the expected decision solely from the last observed result.
4. Generate a preview into a new folder. Inspect the changes before copying the project files and index into your checkout. The preview uses the checked-in SDK and preserves the relative link. Keep `projects/sdk` unchanged.
5. Run build and test from a clean checkout of the result. Record CLI, source, SDK, vectors, decisions and executable digests. Document any limits and give separate evidence for running the patch on a listener.

```sh
sha256sum "$project/vectors.json"
preview=$(mktemp -d)
python3 -B scripts/local_projects.py --render "$preview/projects"
# Review and apply the intended files, then run the repository checks.
python3 -B scripts/check-patches.py --base origin/main
python3 -B scripts/test-local-projects.py
```

The offline checker verifies source, metadata, SDK members, the expected file digest and the project index. CI runs these structural checks without executing contributor code. Each linked project must keep the original authorization, licensing and release holds. See the [project kit verification record](CHANGELOG.md) for the limits of this round.

On a trusted Linux development host, maintainers can use `python3 -B scripts/local_projects.py --compile-unlinked` to compile the sources without project folders and inspect their unsigned binaries. This requires the pinned Rust toolchain, the system linker and `nm` from GNU binutils. It uses private temporary storage, prints each digest and deletes the temporary outputs. It leaves all release holds in place and never loads those modules.
