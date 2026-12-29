# Run a patch from this checkout

Find your advisory in the [project index](INDEX.md). Start with the
[PyJWT example](#try-the-pyjwt-example) or substitute another linked folder.
You can build and test these local projects with a compatible CLI without
an account, Sphinx license, running Service or publisher key. Each uses the same
[pinned SDK](#which-sdk-do-these-modules-use). For the Log4j project,
[check for edit support](#choose-block-or-sanitize) first.

Before deployment, [check which requests the module restricts](../docs/verification/request-compatibility.md).
A successful build does not establish that your application accepts a sample.

| Goal | Start here |
| --- | --- |
| Check decisions offline | [Build and test a project](#try-the-pyjwt-example) |
| Test synthetic traffic | [Generate repeatable cases before packaging](#test-synthetic-traffic) |
| Observe a project on a running listener | [Install the directory in shadow mode](#try-a-module-on-a-test-listener) |
| Share a signed file | [Prepare an isolated release](#optional-private-packaging) |
| Publish to an approved Registry | [Check the publisher and software](#distribute-through-the-registry) |
| Check every project | [Measure the branch and compare the results](#check-the-branch) |
| Check a listener result | [Identify the exact release and cases](PREVIEW.md#current-checkout) |

## Check your tools

Use a trusted checkout and the [signed Eden CLI](https://eden.dev/docs/cli)
for Linux AMD64 GNU. Verify the commands you need on your machine.
If you already built this project, [retest or rebuild](#rebuild-a-project).
Use the latest signed release from your selected CLI branch. Keep the
[earlier listener check](PREVIEW.md#released-sphinx-image) with the image
it measured. Check availability of the publishing commands separately.

```sh
command -v eden
eden --version
eden patch build --help
eden patch test --help
```

If a command is missing, check the [CLI release notes](https://eden.dev/changelog/cli).
If you have several installations, check that your shell is running the
one you updated. On Linux, `type -a eden` in Bash lists the choices.
On a connected machine, run `eden update` and check `eden --version` again.

An older standalone CLI can report `could not download from the Eden CLI release channel`
because it requests a retired signature file. If you can reach the
[latest manifest](https://eden.dev/eden/releases/latest/manifest.json)
and the update still fails, follow the [official install steps](https://eden.dev/docs/cli#install)
to replace the standalone CLI. The installer verifies the signed manifest,
archive and executable. Stop if verification fails.

In Bash, refresh the command lookup and check that your executable matches
this checkout. Run from the repository root with Python 3.11 or newer.

```sh
hash -r
command -v eden
eden --version
python3 -B scripts/check-patches.py --cli "$(command -v eden)"
```

If the comparison fails, check your installation path and the
[branch measurements](#check-the-branch). A new checkout cannot upgrade
an installed CLI or a running listener.

| What you need | Where to check |
| --- | --- |
| HTTP SDK | Compare `sdk_sha256` in `patch.toml` with the [archive digest](#which-sdk-do-these-modules-use). The [manifest](sdk/release.json) identifies the compiler, target and ABI. |
| New project | Use `eden patch init my-patch` in a fresh directory. Keep the generated SDK and read the patch version from the example release declaration. |
| IP module | Check `eden patch init --help` for `--ip`. Use the IP starter and its own SDK. An HTTP project cannot inspect IP packets. |
| Running listener | Check the installed Sphinx Full image, supported protocols and minimum CLI against your release metadata. See [listener setup](../docs/sphinx-remediation.md#connect-to-the-test-service). |
| Registry | Check the [publisher requirements](../skills/eden-patch-publish/SKILL.md) before preparing a distribution. |

## Check the branch

For one project, start with the [CLI walkthrough](#try-the-pyjwt-example).
To compare your tools with this checkout, use the same Linux prerequisites
and Python 3.11 or newer. Run from a trusted repository root. The first
`eden patch init` may download the SDK. With that SDK cached and the Rust
toolchain installed you can repeat the measurement offline.

```sh
eden --version
python3 -B scripts/measure-projects.py --advisory CVE-2026-102265
results=$(mktemp)
python3 -B scripts/measure-projects.py > "$results" && echo "$results"
```

The first measurement checks PyJWT. Omit `--advisory` to run every CLI
project and list each standalone entry under `excluded`. The tool checks
the starter's SDK against this checkout, then runs `eden patch build` and
`eden patch test` on clean temporary copies. It leaves local binaries,
publisher declarations and the publication ledger alone. A failed check
exits nonzero. Discard the output file if the command fails.

To check the latest public releases and reproduce the recorded results in
one pass, add `--check-public` to the measurement. For a quick check, add
`--advisory CVE-2026-102265` to check only PyJWT.

```sh
python3 -B scripts/measure-projects.py --check-public
```

This option reads the public [CLI manifest](https://eden.dev/eden/releases/latest/manifest.json)
and [Sphinx catalogue](https://license.eden.dev/v1/public/sphinx/images)
before and after the run. It compares the signed installer’s executable
with this checkout before running it. Use a verified installation. The
comparison alone cannot authenticate the installer. The latest installable
Linux AMD64 Full OCI image must match this branch for both license modes.
The command checks the starter SDK and fresh CLI results against the
[recorded measurements](../proof/cli-current.json). It sends no patch inputs
to either metadata endpoint and never loads an image.

The full run also checks the generated package templates and compiles each
standalone source with the same SDK. Install GNU binutils for `nm`. The check
inspects the target architecture, exported entry point and absence of imports
without loading those modules. A failed build or inspection stops the run.
Each standalone digest appears on standard error. The JSON on standard output
keeps these entries under `excluded` because they have no CLI case results.
Release holds stay in place. A single-project run skips these extra checks.

If the releases differ, check for a newer catalogue checkout. Maintainers
can [refresh the measurements](#maintain-the-catalogue) after review.
Omit `--check-public` for offline work or to measure a different toolchain.
Keep the new results separate until reviewed.

If the index flags a route sample, [replay the route checks](../docs/verification/request-compatibility.md#route-samples)
and check whether your application accepts them. These samples run separately
from the project's own cases.

Compare the [recorded CLI and SDK](../proof/cli-current.json) with your
results. For the same inputs compare the source, case, decision and module
digests. If your CLI or SDK differs, keep a separate result and review any
changes. Do not copy an earlier listener result onto a new image.

Before a listener check, set `SPHINX_ARCHIVE` to the path of your original
Linux AMD64 Full OCI archive. If you already have it, skip the download.
Otherwise, sign in with `eden login` using an entitled account and check
the available images against the [release metadata](../proof/release-target.json).
Image access is separate from `eden patch login`.

```sh
eden image list --sphinx --flavor sphinx-full --install-form oci --architecture linux-amd64
```

If the command succeeds with an empty `releases` list, run
`eden image list --sphinx --architecture linux-amd64`. Check the
`build_variant`, `install_form` and `artifact_version` on rows marked
`is_latest`. The public catalogue shows published images. Your terminal
sees the catalogue for the license selected during sign-in. A latest
`sphinx-http` row cannot stand in for `sphinx-full`. If Full is missing,
confirm the license with its owner. You can still build, test and
[sign a local test file](#sign-a-local-test-file) offline.

`eden image pull` selects the latest entitled release. Only use it here
when that release matches the target. Choose a new output path outside
the checkout. If the release has moved on, obtain the original archive
from the release owner.

```sh
SPHINX_ARCHIVE="$HOME/sphinx-full-linux-amd64.oci.tar"
eden image pull --sphinx --flavor sphinx-full --install-form oci --architecture linux-amd64 --output "$SPHINX_ARCHIVE"
```

Compare the installed CLI and original image bytes before loading the image.
Stop on a mismatch. If your shell uses an alias or function, pass the path
to the actual Linux AMD64 executable.

```sh
python3 -B scripts/check-patches.py --cli "$(command -v eden)" --image "$SPHINX_ARCHIVE" --advisory CVE-2026-102265
```

The checker compares the length and SHA-256 of each file. You can
[check the CLI alone](../proof/README.md#verify-the-released-cli) without an image.
Follow the [listener comparison](PREVIEW.md#run-a-listener-comparison)
to check delivery. Test Block and Sanitize separately for the editor. Check
receiver counts and the exact forwarded bytes before claiming a correction.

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

Use the [PyJWT walkthrough](../docs/verify-pyjwt.md) for the offline
library check, shadow deployment and receiver counts.

For another advisory, check the counts in its own README. The
[current CLI results](../proof/cli-current.json) include Log4j. A project
with continuation cases alone still needs a test of the proposed protection.
Ten standalone sources need different checks or have a hold.
See the [individual limits](INDEX.md) before using any result.

## Test synthetic traffic

Use the [traffic skill](../skills/eden-patch-traffic/SKILL.md) to check
realistic examples before packaging a local HTTP/1 project. Confirm the
optional `X-Example-Trace` field has no application meaning. From the
repository root, with the toolchain installed, run

```sh
project=projects/pyjwt-deeply-nested-token-header-guard
python3 -B scripts/measure-projects.py --traffic "$project" --seed 42
```

The command builds a temporary copy and runs the original cases plus two
trace variations through the CLI. Add `--controls "$file"` for independent
[synthetic cases](#maintain-the-catalogue). Leave space for the added header
within each batch's limits. The seed defaults to zero. Keep the same seed,
inputs and tools to reproduce a run. Read each batch's `matched` counts in
the JSON. Repeats do not increase the number of distinct application rules.

If all checks match and only continued requests were tested, the command
reports `preservation_only` and exits 2. Add a reviewed refusal to the
project or the extra file. For Sanitize, put the first exact edit in the
project’s `vectors.json` before adding extra cases. An editor missing that
case can fail earlier. A successful result covers only these complete
requests on the emulator. Check the listener separately.

If `--traffic` stops with a runtime code such as `PATCH_MODULE_INVALID`,
run `eden patch test "$project"` and check `runtime.status` and
`runtime.next_step`. The examples can all pass while the CLI reports
`blocked`. Check the pinned SDK, module size and isolated profile, follow
the CLI guidance, rebuild and repeat the same seed. Keep the patch out of
the release queue until the runtime check succeeds.

### Generate JSON examples

Consider a cart that accepts integer counts and refuses fractional quantities.
A product name or label can contain the word “quantity” without changing
that rule. [Review the example's limits](../docs/case-studies/CVE_2026_119171.md)
first. This is a local practice set. Use fresh inputs for independent review.

From the repository root, save the following as `cart.json` outside the
checkout. Point `file` to its location.

```json
{
  "path": "/wc-ajax/add_to_cart",
  "ordinary": [{"quantity": 6}, {"quantity": 18}],
  "lookalike": [{"label": "quantity", "quantity": 12}, {"name": "café", "quantity": 48}],
  "refuse": [{"quantity": 3.5}, {"quantity": 7.25}]
}
```

```sh
project=projects/woocommerce-paid-option-surcharge-bypass-guard
python3 -B scripts/measure-projects.py --traffic "$project" --json-families "$file" --seed 42
```

The generator builds complete HTTP/1.1 POST requests for `example.invalid`
in memory. Each object gets compact and spaced JSON, each with the original
headers and two trace variants. These six objects give **36 additional
checks**. Expect eight continuations and four refusals in each of `controls`,
`controls_short` and `controls_long`. The project batches remain separate.

For another policy, supply 3–32 distinct, nonempty JSON objects in total,
with at least one per group. Use a simple absolute path with letters,
digits, underscores, hyphens and single slashes. Leave space for framing
within the 1 MiB batch limit. Keep the input file and seed. The report
includes the file digest and group sizes. Objects run in ordinary, lookalike,
refuse order, compact first within each pair. A mismatch stops the check.
Review the expectation and route before making a change.

Use `--controls` for exact byte representations, including JSON where
number or string formatting matters. Use one option at a time. No command
here opens a listener or tests application billing.

## Choose Block or Sanitize

The [Log4j project](log4j-jndi-lookup-guard/README.md) proposes replacements
in **unsigned, plain-text bodies** on exactly `POST /api/log HTTP/1.1`.
Other request lines pass unchanged. The marker comparison is case-sensitive.
Use it only on a dedicated route that accepts these
changes. Keep the application updated. Other inputs and equivalent expressions
remain outside this demonstration.

From the checkout root, use a fresh project or [rebuild](#rebuild-a-project).

```sh
project=projects/log4j-jndi-lookup-guard
eden patch build "$project"
eden patch test "$project"
eden patch install --help
```

Expect **five cases**. Two continue unchanged. Three propose exact replacements,
including two spans in a UTF-8 body. The test checks the module's proposed
bytes. If you see `unknown variant edit` or help lacks `--action`, this CLI
cannot complete the workflow. [Check for an update](#check-your-tools).
Keep the expectations and capability mask intact.

Use the [isolated listener setup](#try-a-module-on-a-test-listener) to select
your Service context and an empty test interlay. Check the listener first.

```sh
eden --context sphinx interlay patch-policy get "$INTERLAY"
```

Confirm that **both** `runtime.supported_actions` from the test and
`supported_actions` from the listener include your choice. Keep any required
evidence policy in force. Choose **one** installation below. Each takes effect
immediately. Use `--shadow` for observation before enforcement.

**Block** is the default. A proposed edit stops the request.

```sh
eden --context sphinx patch install "$INTERLAY" "$project" --name log-redact
```

**Sanitize** allows a validated correction. An explicit refusal still blocks.

```sh
eden --context sphinx patch install "$INTERLAY" "$project" --name log-redact --action sanitize
```

Read the policy again and match the executable digest and action. In shadow,
the original request reaches the application. After enforcement, replay the
[five inert requests](log4j-jndi-lookup-guard/vectors.json) one at a time
on the isolated listener. Check the actual receiver for each request.

| Expected by the module | Block | Sanitize |
| --- | --- | --- |
| Continue | One unchanged delivery | One unchanged delivery |
| Edit | Refused, zero deliveries | One corrected delivery with one accurate Content-Length |
| Refusal or rejected correction | Zero deliveries | Zero deliveries |

Compare each corrected body with the ordered replacements in the test file.
Preserve all other body bytes and the unrelated test header. Count bytes,
including multibyte characters. Stop on worker errors, duplicate deliveries
or an unexpected body. For `PATCH_ACTION_UNSUPPORTED`, check both action lists.
For `PATCH_EDIT_INVALID`, check the original offsets, allowed field and media type.

Remove the enforcing module and verify the baseline before switching actions.
For an unpromoted shadow, add `--shadow` to the remove command.

```sh
eden --context sphinx patch remove "$INTERLAY" log-redact --confirm
eden --context sphinx interlay patch-policy get "$INTERLAY"
```

The [private release steps](#optional-private-packaging) use the same module.
Select the action again on each installation, including signed-file installs.
The other generated projects declare no edits. In particular, preserve signed
PyJWT tokens and refuse the covered requests. The [Next.js project](../cve/CVE-2025-29927/README.md)
remains held because the listener cannot authorize that application header.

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
| `projects/<module>/vectors.json` | One complete HTTP/1.1 request per case. The emulator checks `continue`, `refuse` or an exact `edit` proposal on compatible builds. |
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

## Model attribution

Readers can find **Models used to write this patch** in the advisory and the
patch README when the author provides it. An absent list means the author
made no declaration. The list is optional and self-reported. It grants no
verification tier and leaves publisher responsibility unchanged.

When you use a coding agent to write or materially revise the module, the
authoring skills tell it to add its own public model ID unless you opt out.
A human author can also record a known contribution. Use the identifier the
provider or harness reported for that work. Keep earlier entries in order
and append each distinct ID once. Skip reviews, tests, packaging and docs-only
work. Never infer an ID from the prose, the tool name or a routing alias.
Omit unknown or private IDs. Keep prompts, accounts and credentials out of
the list.

For a catalogue patch, add the optional field to
`cve/<ID>/http-request-filter/module.toml`. These examples are fictional.

```toml
generation_models = ["example/model-a", "example/model-b"]
```

Use the exact spelling. Each ID can contain up to 160 ASCII characters.
Separate name components with `/` and an optional final version tag with
`:`. Start each component with a letter or digit. Subsequent characters
can also include `.`, `_`, `+` and `-`. Omit the field when there are no
entries. [Regenerate the advisory](../docs/sdk-catalogue.md#update-a-module)
and [render the project](#maintain-the-catalogue) before review. The native
SDK build also carries the list into its project README.

For an independent CLI project, edit the project's `README.md` directly.
Use one section like this before the license notice, preserving all other text.

```markdown
## Models used to write this patch

Reported by the author.

- `example/model-a`
- `example/model-b`
```

Check the list in both archive READMEs before signing. Changing it changes
the package bytes. Never edit an existing signed release in place.

## Optional private packaging

Local builds and tests need no release manifest or proof bundle. The
project’s optional `epatch.example.toml` uses `http1-sdk-isolated-v1`.
The advisory’s `epatch/candidate.json` describes a separate native release
using `native-http-proof-v1`. Both share the same HTTP/1 callback and
protocol SDK. [Choose the workflow](../docs/sdk-catalogue.md#choose-the-workflow)
before preparing a release.

For an offline rehearsal in a disposable checkout, keep `tenant_private`
visibility. Use one test UUID throughout the file for `ORGANIZATION_UUID`
and a different test UUID for `RESEARCHER_UUID`. Keep these test
identities and packages local. Skip the account lookup in the organization
instructions below. All scope, hold and content checks still apply.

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

Check the start of `summary` and `limitations` before replacing the review
fields. Stop if a release hold is present. Pass-through cases alone show
that the supplied requests continued. They cannot establish protection.
If a prior test [blocked an ordinary request](../docs/verification/request-compatibility.md#ordinary-refusals),
check representative traffic in shadow mode before enforcement. Keep unresolved
warnings in both fields so readers can see them in the Registry preview.

- For an organization release, set `namespace`, `visibility`, `publisher.kind` and `publisher.id` from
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

### Sign a local test file

For a private test, create a temporary key outside the checkout. From
the repository root, in the same shell as the build, run the following
commands. Stop if any command fails.

```sh
test_dir=$(mktemp -d "$HOME/eden-patch-test.XXXXXXXX")
KEY_FILE="$test_dir/test.der"
STATEMENT="$test_dir/statement.json"
COMMIT_URL="https://github.com/eden-dev-inc/cve/commit/$(git rev-parse HEAD)"
eden patch key local --key "$KEY_FILE"
```

Check that `enrolled` is `false`. Set `KEY_ID` and `PUBLISHER_PIN` to the
`key_id` and `publisher_pin` from that output. Keep the key file private.
Use the example commit URL only for unchanged source from this repository.
A test key cannot publish to the hosted Registry.

### Sign and package

For an organization release, use the [enrolled key and independently checked pin](../skills/eden-patch-publish/SKILL.md#check-the-publisher-key).
Set `COMMIT_URL` to the full GitHub or GitLab.com URL for the exact reviewed
source commit and `STATEMENT` to a new private output path outside the
project. For the local test, use the values from the previous step.

The signer runs the first command. The packager receives the detached
statement and checks the pair against the trusted pin.

```sh
eden patch sign "$project/dist/runtime.tar" --source "$project/dist/source.tar" \
  --key-id "$KEY_ID" --key "$KEY_FILE" --source-commit "$COMMIT_URL" \
  --output "$STATEMENT"
eden patch package "$project" --publisher-statement "$STATEMENT" \
  --publisher-pin "$PUBLISHER_PIN"
```

Expect `dist/release.epatch` with `signed: true` and `published: false`.
The file hash covers a different container from the Runtime TAR.

For the offline rehearsal, remove the disposable test key after signing.
Keep the public pin for [installation on your isolated listener](PREVIEW.md#repeat-the-signed-file-check).
Do not distribute the test package or use its statement for publication.

The [signed PyJWT example](PREVIEW.md#test-a-signed-pyjwt-file) used a
temporary test publisher and established no Registry identity.

## Distribute through the Registry

The [private publication walkthrough](../skills/eden-patch-publish/SKILL.md#preview-the-isolated-release)
uses the signed Runtime and source pair. It checks an offline preview before
any authorized upload and compares the downloaded bytes with the original.
A preview reserves no version. Publishing leaves the listener unchanged.

### Download a Runtime by version

For an isolated HTTP/1 release, get the Registry version UUID, Runtime
SHA-256 and byte count from the publisher through a trusted channel.
Set `VERSION_ID` to that UUID. A CVE tag can match several versions.
The package version, software UUID and digest of the signed `.epatch`
identify different things.

Use an account with download access to the same Registry and audience.
For Eden's hosted Registry, run `eden patch login` if needed. In an empty
private directory on Linux, run the following without a Service context.
You don't need the author's checkout or signing key.

```sh
umask 077
eden patch pull "$VERSION_ID" --output runtime.tar &&
  sha256sum runtime.tar &&
  wc -c < runtime.tar
```

Check the CLI's `archive.version_id` against the UUID. Both the command
output and the CLI's `archive.sha256` and `archive.size_bytes` must match
the publisher's Runtime values. Stop on any error or mismatch.

If a software search misses the release, try the CVE tag or package name.
The software filter can omit a result when it cannot compare version
ranges. `eden catalogue list` looks up software IDs. A successful pull
confirms delivery of that version. Check the affected software, version
and [module limits](../docs/patch-readiness.md#local-scope) separately.

### Try a signed release in shadow

Get `PUBLISHER_PIN` from an [independently trusted source](../skills/eden-patch-publish/SKILL.md#check-the-publisher-key).
Complete the [test listener setup](#try-a-module-on-a-test-listener) and
check its evidence policy. For the hosted version, the installer fetches
the signed release by UUID. The downloaded Runtime TAR is for comparison.

```sh
eden --context sphinx patch install "$INTERLAY" --registry-version "$VERSION_ID" \
  --publisher-pin "$PUBLISHER_PIN" --shadow
eden --context sphinx interlay patch-policy get "$INTERLAY"
```

For a signed isolated file, replace `--registry-version "$VERSION_ID"`
with its `.epatch` path. Keep the same independently verified pin.
Check the executable digest and shadow decisions as in the listener test.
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

The [additional HTTP/1 controls](../docs/case-studies/README.md#http1-operation-controls-under-review) have local tests only.
To validate earlier listener results, the checker reconstructs the measured CLI report for both existing inventories.
The reconstructed bytes must match the original report digest. Additional projects remain pending on that listener.


The following steps are for contributors. Customers can run a project as checked in.

1. Follow the [source procedure](../docs/sdk-catalogue.md#update-a-module) for source changes. Check the candidate and the [SDK index](../proof/sdk-catalogue.csv).
2. Author `projects/<module>/vectors.json` as a UTF-8 array of 1–64 synthetic cases within 1 MiB. Include an ordinary request and any independently established refusal. Use a complete HTTP/1.1 frame with CRLF and a correct byte length. For `continue` and `refuse` supply only `request` and `expected`. For a reviewed body editor, include an `edit` case with an `edits` array of 1–32 ordered non-overlapping spans. Use zero-based `start` and exclusive `end` byte offsets in the original frame, and UTF-8 `replacement` strings totaling at most 65,536 bytes.
3. Record one row in [local-controls.csv](../proof/local-controls.csv) with the advisory, canonical source digest from the SDK index, the SHA-256 of the exact vectors file, a relevant repository reference and a short explanation. When either digest changes, review the cases against the new source. Never infer the expected decision solely from the last observed result.
   When adding cases to a previously measured Block project, append to the original array. Preserve the original entries and their order so the checker can verify the historical digests. Remeasure the whole project. Earlier listener results no longer apply to the expanded set.
4. Generate a preview into a new folder. Inspect the changes before copying the project files into your checkout. Keep `projects/sdk` unchanged. If a measurement is missing or stale, the preview marks all CLI projects unmeasured. Leave that preview index outside your checkout.
5. [Measure the branch](#check-the-branch) after reviewing the changed files. Compare the SDK, compiler, CLI, source, cases, decisions and module bytes. Keep the full measurement separate from the single-project output.
6. [Replay the route samples](../docs/verification/request-compatibility.md#route-samples) before replacing the reviewed records. If the module or decisions changed, examine the differences on a clean copy using `eden patch test`. Never infer an updated result from the previous run.
7. Have a maintainer review both records. Update `proof/cli-current.json` and its SHA-256 in both `CURRENT_SHA256` and the `cli_record_sha256` field of `proof/route-samples.json`. Keep the reviewed vectors with their measured module, vector and decision digests. Update `ROUTE_SHA256` with the resulting route file digest. Both constants live in `scripts/local_projects.py`. Document limits and give separate evidence for running the patch on a listener.

```sh
sha256sum "$project/vectors.json"
preview=$(mktemp -d)
python3 -B scripts/local_projects.py --render "$preview/projects"
# Review and apply the intended project files. Measure and review the complete checkout.
# After updating the reviewed record and digest, render again into a fresh folder.
python3 -B scripts/local_projects.py --render "$preview/measured"
# Review and apply the measured INDEX.md before running the repository checks.
python3 -B scripts/check-patches.py --base origin/main
python3 -B scripts/test-local-projects.py
```

The offline checker verifies source, metadata, SDK members, the expected file digest and the project index. CI runs these structural checks without executing contributor code. Each linked project must keep the original authorization, licensing and release holds. See the [project kit verification record](CHANGELOG.md) for the limits of this round.

On a trusted Linux development host, maintainers can use `python3 -B scripts/local_projects.py --compile-unlinked` to compile the sources without project folders and inspect their unsigned binaries. This requires the pinned Rust toolchain, the system linker and `nm` from GNU binutils. It uses private temporary storage, prints each digest and deletes the temporary outputs. It leaves all release holds in place and never loads those modules.
