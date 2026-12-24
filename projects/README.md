# Run a patch from this checkout

Find your advisory in the [project index](INDEX.md). Start with the
[PyJWT example](#try-the-pyjwt-example) or substitute another linked folder.
You can build and test all 301 local projects without an account, Sphinx
license file, running Service or publisher key. Each uses the same [pinned SDK](#which-sdk-do-these-modules-use).

| Goal | Start here |
| --- | --- |
| Check decisions offline | [Build and test a project](#try-the-pyjwt-example) |
| Observe a project on a running listener | [Install the directory in shadow mode](#try-a-module-on-a-test-listener) |
| Share a signed file | [Prepare an isolated release](#optional-private-packaging) |
| Publish to an approved Registry | [Check the publisher and software](#distribute-through-the-registry) |
| Check the recorded results | [Compare the released CLI and Sphinx listener measurements](PREVIEW.md#released-sphinx-image) |

## Check your tools

Use a trusted checkout and the [signed Eden CLI](https://eden.dev/docs/cli)
for Linux AMD64 GNU. Verify the commands you need on your machine.
If you already built this project, [retest or rebuild](#rebuild-a-project).
The [release check](PREVIEW.md#released-sphinx-image) covers local builds,
tests, installation, promotion and removal. Check availability of the
publishing commands separately.

```sh
eden --version
eden patch build --help
eden patch test --help
```

If a command is missing, check the [CLI release notes](https://eden.dev/changelog/cli).
Run `eden update` on a connected machine and check `eden --version` again.
Stop at the last supported step if a command remains unavailable. A new
source checkout cannot upgrade an installed CLI or a running listener.

| What you need | Where to check |
| --- | --- |
| HTTP SDK | Compare `sdk_sha256` in `patch.toml` with the [archive digest](#which-sdk-do-these-modules-use). The [manifest](sdk/release.json) identifies the compiler, target and ABI. |
| New project | Use `eden patch init my-patch` in a fresh directory. Keep the generated SDK and read the patch version from the example release declaration. |
| IP module | Check `eden patch init --help` for `--ip`. Use the IP starter and its own SDK. An HTTP project cannot inspect IP packets. |
| Running listener | Check the installed Sphinx Full image, supported protocols and minimum CLI against your release metadata. See [listener setup](../docs/sphinx-remediation.md#connect-to-the-test-service). |
| Registry | Check the [publisher requirements](../skills/eden-patch-publish/SKILL.md) before preparing a distribution. |

## Try the PyJWT example

Start from a trusted Git checkout that preserves symbolic links. Keep the `projects/sdk` directory next to the module folders. You need Bash, GNU coreutils, a system linker and rustup. The emulator also needs Bubblewrap at `/usr/bin/bwrap` and unprivileged user namespaces. Use an isolated Linux development environment that supports them.

From the repository root, run this once while connected. Rustup reads the project's `rust-toolchain.toml`. Skip it if the exact toolchain is already installed. If the build reports `rustup: command not found` even though your shell finds it, check where rustup is installed. The CLI looks in `/usr/bin`, `/bin`, `$CARGO_HOME/bin` and `$HOME/.cargo/bin`. For a custom Rust installation, set `CARGO_HOME` to the absolute path of the directory containing its `bin` folder.

```sh
(cd projects/pyjwt-deeply-nested-token-header-guard && rustup toolchain install --profile minimal)
```

From the repository root, inspect [the advisory](../cve/CVE-2026-102265/README.md) and the [callback](pyjwt-deeply-nested-token-header-guard/src/lib.rs).
For a first build, run these commands offline. If the project already has
`patches/patch.bin`, [retest or rebuild](#rebuild-a-project).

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

Compare `artifact_sha256` in both reports and `sdk_manifest_sha256` with
[the shared manifest](#which-sdk-do-these-modules-use). Expect `qualification`
to be `unsigned`. The five locations are a query parameter, an Authorization
field, a cookie, a JSON body and a form body. At each location ordinary and
quoted values and the depth-64 example continue. The depth-65 example is
refused. That gives **15 continuations and 5 refusals**. The inert examples
carry no usable login. Follow the [upstream advisory](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-8wjv-2p76-3863)
when updating PyJWT.

For another advisory, check the counts in its own README. The
[recorded local run](PREVIEW.md#local-cli-check) includes 81 projects with
both decisions and 220 with continuations only. The other 11 sources need
different checks or have a hold. See the [individual limits](INDEX.md)
before using any result.

## Rebuild a project

To repeat the check with the same executable, run `eden patch test "$project"`.
The CLI rebuilds in temporary storage and compares the result to
`patches/patch.bin`. It stops if the bytes differ.

A new build refuses to overwrite `patches/patch.bin`. To rebuild after a
source change, move that one file to a fresh directory outside the checkout.
From the repository root with `project` set to the module directory, run

```sh
backup=$(mktemp -d) &&
  mv "$project/patches/patch.bin" "$backup/patch.bin" &&
  eden patch build "$project" &&
  eden patch test "$project"
```

Keep the saved file until you have checked the new digest and decisions.
For new packages use a fresh output directory and verify both archives.

## Try a module on a test listener

Use an authorized, isolated HTTP/1 interlay with a counting test origin.
[Connect to the intended Service](../docs/sphinx-remediation.md#connect-to-the-test-service)
first. Substitute your saved context for `sphinx` and your interlay name or
UUID for `web` throughout. Clear Service overrides in each new shell.
Keep the application’s normal authentication in place.

Use HTTPS for a remote management URL. The patch commands accept plain
HTTP only on explicit loopback addresses such as `http://127.0.0.1:8000`.
An internal Docker bridge address is a remote address to this check.
This restriction applies to the management API. Send the test cases to
the interlay’s separate HTTP listener.

```sh
unset EDEN_CLI_SERVICE_URL EDEN_CLI_BEARER_TOKEN EDEN_CLI_ORGANIZATION
INTERLAY=web
eden --context sphinx doctor
eden --context sphinx interlay patch-policy get "$INTERLAY"
```

Check the organization, interlay UUID and `availability: running`. Start with
an empty patch list, no conflicting native deployment and a verified baseline.
Stop for any [hold](../docs/patch-readiness.md) or missing permission. If
policy requires a tier or Lean, supply `--evidence "$RECEIPT"` on install
with the original signed receipt for this exact executable. A local test
grants neither. Installing the directory needs no Registry upload.

```sh
eden --context sphinx patch install "$INTERLAY" "$project" --name pyjwt --shadow
eden --context sphinx interlay patch-policy get "$INTERLAY"
```

Match the shadow `sha256` to the tested `artifact_sha256`. Send one
existing case at a time and repeat the policy read after each request.
Wait for one decision before continuing. A forwarded request can lack a
shadow decision, as the [PyJWT listener check](PREVIEW.md#separate-pyjwt-listener-check)
shows. Compare `continued`, `refused` and `errors` with your expected
decisions and origin log. Stop if a decision is missing or errors increase.

With approval to enforce those decisions, promote the same installed module.

```sh
eden --context sphinx patch promote "$INTERLAY" pyjwt
eden --context sphinx interlay patch-policy get "$INTERLAY"
```

Confirm that the interlay revision advanced and the executable digest
stayed the same. Check the origin counts again. To remove the enforcing
module, run the commands below. If you stopped before promotion, add
`--shadow` to the remove command to select the shadow slot.

```sh
eden --context sphinx patch remove "$INTERLAY" pyjwt --confirm
eden --context sphinx interlay patch-policy get "$INTERLAY"
```

Verify that the patch list is empty and the baseline has returned.
[Rollback and removal](../docs/sphinx-remediation.md#enforce-and-remove)
have different effects on a slot’s saved revisions.

## Keep the three formats straight

| Input | What consumes it |
| --- | --- |
| `projects/<module>/patch.toml` | The local CLI authoring workflow. The source is in `src/lib.rs`. |
| `projects/<module>/vectors.json` | The offline emulator. A vector is one complete HTTP/1.1 request and its expected `continue` or `refuse` decision. |
| `cve/<advisory>/http-request-filter/epatch/` | Unsigned candidate metadata and Runtime template. The native profile has separate admission requirements. |

### Which SDK do these modules use?

The [shared SDK](sdk/) exposes `eden_gateway_remediation::http1::Request` for HTTP/1.x. The host still exports `eden_http_proof_remediation_v1`. The seven HTTP/3 adapters use `http3` for decoded fields and the `eden_http3_remediation_v1` export. They require their own [compatibility build](../docs/sdk-catalogue.md#build-unsigned-modules).

Both the local `patch.toml` and the private release example pin [the public SDK archive](../docs/sdk-catalogue.md#verify-the-sdk). Compare these SHA-256 digests even when two SDKs display the same version.

| File | SHA-256 |
| --- | --- |
| Archive | `def44899f6c666976475eadae33c494198dd44749f7cea55273e7905798dc22c` |
| [release.json](sdk/release.json) | `43d48745abd33d554daa66fe23a09d14897db0ccc60caa041594bb4436aee7ac` |

The current CLI requires the exact `sdk_sha256` line in `patch.toml`.
Start an independent HTTP/1 module with `eden patch init ./my-patch`.
Use `http1::Request`, review its capability mask and supply its own cases.
Keep the generated patch version for the first build. Check Registry availability and publisher policy
before selecting a release version. The SDK is [Apache-2.0](sdk/LICENSE) and the catalogue callback code is [MIT](../PATCH-LICENSE).

## Optional private packaging

Local builds and tests need no release manifest or proof bundle. The
project’s optional `epatch.example.toml` uses `http1-sdk-isolated-v1`.
The advisory’s `epatch/candidate.json` describes a separate native release
using `native-http-proof-v1`. Both share the same HTTP/1 callback and
protocol SDK. [Choose the workflow](../docs/sdk-catalogue.md#choose-the-workflow)
before preparing a release.

For a private organization release, work in a separate trusted checkout.
Follow the [publisher checklist](../skills/eden-patch-publish/SKILL.md#identify-the-publisher-and-software)
to obtain the actual organization, submitting researcher and software IDs.
Confirm distribution rights, name and version availability, approval and
all [release limits](../docs/patch-readiness.md) before you sign.

From the repository root, set `project` to the reviewed directory. Run the
local build and test in this checkout first. Keep `patch.toml` unchanged.
Copy the example once, then edit the new file.

```sh
cp -n "$project/epatch.example.toml" "$project/epatch.toml"
```

- Set `namespace`, `visibility`, `publisher.kind` and `publisher.id` from
  `eden patch whoami`. Replace every `ORGANIZATION_UUID`, including
  `tenant_id`, and use `researcher_id` for `RESEARCHER_UUID`.
- Replace `REVIEW_COMPONENT` and `REVIEW_VERSIONS` with reviewed coverage.
  Match it to `targets.json`. Check the title, package name and version,
  advisory, README, limitations, source and license. Preserve all
  [packaging notices](../docs/epatch-standard.md#packaging-notices).
  The complete [MIT notice](../PATCH-LICENSE) belongs in the source
  `LICENSE` and the project README used by both archives. Preserve the SDK's
  own license and notices separately.
- Compare `compatibility.capabilities` with `runtime.capabilities` from the
  initial local test. Keep the exact SDK pin.

Run `eden patch test "$project"` again. It checks packaging in memory.
Continue only if all cases still pass and `runtime.status` is
`isolated_runtime_verified`. Record `runtime.runtime_sha256` before
creating the files.

```sh
eden patch release "$project"
sha256sum "$project/dist/runtime.tar"
```

Match the recorded digest to the release’s `sha256` and to the on-disk
Runtime hash. Match `package.artifact_sha256` to the tested executable.
The release creates the unsigned pair `dist/runtime.tar` and `dist/source.tar`.
Keep both unchanged. Check that both READMEs match the project README,
the source `LICENSE` matches `PATCH-LICENSE` and the Runtime `LICENSE` contains
only `MIT` and a newline. Any change to these inputs requires new archive
digests and a fresh review.

For an approved local signer, use the [enrolled key and independently checked pin](../skills/eden-patch-publish/SKILL.md#check-the-publisher-key).
Set `COMMIT_URL` to the full GitHub or GitLab.com URL for the exact reviewed
source commit and `STATEMENT` to a new private output path outside the
project. The authorized signer runs the first command. The packager
receives the detached statement and checks the pair against the trusted pin.

```sh
eden patch sign "$project/dist/runtime.tar" --source "$project/dist/source.tar" \
  --key-id "$KEY_ID" --key "$KEY_FILE" --source-commit "$COMMIT_URL" \
  --output "$STATEMENT"
eden patch package "$project" --publisher-statement "$STATEMENT" \
  --publisher-pin "$PUBLISHER_PIN"
```

Expect `dist/release.epatch` with `signed: true` and `published: false`.
The file hash covers a different container from the Runtime TAR.
The [signed PyJWT example](PREVIEW.md#test-a-signed-pyjwt-file) used a
temporary test publisher and established no Registry identity.

## Distribute through the Registry

The [private publication walkthrough](../skills/eden-patch-publish/SKILL.md#preview-the-isolated-release)
uses the signed Runtime and source pair. It checks an offline preview before
any authorized upload and compares the downloaded bytes with the original.
A preview reserves no version. Publishing leaves the listener unchanged.

For a signed isolated file, substitute its path for the project directory
in the shadow install and add `--publisher-pin "$PUBLISHER_PIN"`. For a
hosted release, use `--registry-version "$VERSION_ID"` instead of that path
with the same independently verified pin and Registry read access.
[Named self-hosted registries](https://eden.dev/docs/cyber/patch-registry)
have separate context selection rules. For a proof-backed native upload,
follow the [signed bundle procedure](../docs/sphinx-epatch.md).

## If a check stops

| Symptom | Next step |
| --- | --- |
| Existing or stale `patch.bin` | [Retest or move the old artifact aside](#rebuild-a-project) before rebuilding. |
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
