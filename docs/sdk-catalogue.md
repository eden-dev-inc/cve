# Build a catalogue module with the protocol SDK

Find the advisory in the [source catalogue](../cve/README.md).
For a complete local HTTP/1 project, the [two CLI commands](../projects/README.md#try-the-pyjwt-example)
are the shortest way to reproduce its expected decisions. This guide also covers
sources requiring a different host. Run all commands from the repository root.

## Choose the workflow

The two HTTP/1 workflows share the same callback and pinned SDK. Start with
the [CLI project](../projects/INDEX.md) for a local test. It needs no
`epatch.toml`, proof bundle, Service or Registry account.

| Goal | Inputs | What to expect |
| --- | --- | --- |
| Build and test locally | The checked-in `patch.toml` and `vectors.json` | The `local-http1-author` workspace runs the listed cases offline. |
| Package an isolated HTTP/1 release | Review the project’s `epatch.example.toml` and complete `epatch.toml` | The `http1-sdk-isolated-v1` profile creates a [Runtime and source pair](../projects/README.md#optional-private-packaging). |
| Prepare a native proof-backed release | Review `epatch/candidate.json` and `epatch/epatch.toml.in` under the advisory | The `native-http-proof-v1` profile requires its own qualified producer, signed proof and [independent replay](sphinx-epatch.md). |

Keep each manifest with its matching producer. A matching executable alone
cannot transfer qualification between profiles. The seven HTTP/3 adapters
have their own semantic profile and require a separate host.

## Verify the SDK

Use Python 3.11+, Git and a trusted Linux x86-64 GNU checkout. The checkout
contains the exact [SDK tree](../projects/sdk/) for these projects. [Check your CLI](../projects/README.md#check-your-tools) before you start.
The public offline producer verifies the SDK archive and manifest
before writing a project. Obtain the archive once while connected.

```sh
work=$(mktemp -d)
sdk="$work/eden-epatch-sdk.tar.gz"
printf '%s  %s\n' 43d48745abd33d554daa66fe23a09d14897db0ccc60caa041594bb4436aee7ac projects/sdk/release.json | sha256sum -c - || exit 1
version=$(python3 -c 'import json; print(json.load(open("projects/sdk/release.json"))["version"])')
curl --fail --location --output "$sdk" \
  "https://raw.githubusercontent.com/eden-dev-inc/cve/dba977e60d727accddd9e86430db0d7b760b9001/sdk/releases/$version/eden-epatch-sdk-$version.tar.gz"
printf '%s  %s\n' def44899f6c666976475eadae33c494198dd44749f7cea55273e7905798dc22c "$sdk" | sha256sum -c - || exit 1
(cd projects/pyjwt-deeply-nested-token-header-guard && rustup toolchain install --profile minimal)
```

The archive is 42,066 bytes. The [release manifest](../projects/sdk/release.json)
pins all members, their sizes, the compiler and the Linux target. The SDK
archive digest belongs in `patch.toml` and the local Runtime policy. The version of a patch
comes from its manifest and is independent of the SDK, ABI and package schema.

## Build unsigned modules

Check all sources without executing Rust, then prepare one project offline.
Use a separate new directory for every run. For compilation install Rustup,
the pinned compiler, Bash, GNU coreutils, a C linker and GNU binutils.
Only compile reviewed sources in an isolated environment.

```sh
python3 -B scripts/prepare-sdk-catalogue.py
python3 -B scripts/prepare-sdk-catalogue.py \
  --advisory CVE-2026-102265 --sdk "$sdk" --output "$work/one" --compile
cat "$work/one/build-results.csv"
```

Omit `--compile` to inspect a project without building. Omit `--advisory`
to prepare every entry. The producer verifies all 321 entries before selection,
including each source digest, protocol, export and capabilities. The output
contains an MIT source project, the unchanged Apache-2.0 SDK and an unsigned
Runtime template. The template sets `license = "MIT"`. The patch `LICENSE`
and `README.md` both include the complete [MIT notice](../PATCH-LICENSE).
The SDK retains its own license and notices.

A compiled `patches/patch.bin` must be a little-endian
x86-64 ELF shared object with the expected export and no dynamic imports.

| Source profile | Build and test boundary |
| --- | --- |
| `native-http-proof-v1` | 314 callbacks use `eden_gateway_remediation::http1::Request`. The SDK supplies the `eden_http_proof_remediation_v1` host. |
| `http3-native-incremental-v1` | Seven semantic adapters use `eden_gateway_remediation::http3` and export `eden_http3_remediation_v1`. An ELF check grants no HTTP/3 execution evidence. Use the matching HTTP/3 producer for qualification. |

The [project index](../projects/INDEX.md) identifies 311 CLI projects.
Two sources declare capability mask 15. Only [Log4j](../projects/README.md#choose-block-or-sanitize)
has reviewed plain-text replacements for a compatible listener. Next.js
requires an application header change that the listener cannot authorize.
The remaining HTTP/1 exclusions are withdrawn or held. All seven HTTP/3
entries have deployment holds. The [readiness report](patch-readiness.md)
gives the reason for each. Inspect all 10 standalone sources without loading
their artifacts using the following command.

```sh
python3 -B scripts/local_projects.py --compile-unlinked
```

## Exercise the SDK controls

Nine modules have [additional controls](../proof/sdk-controls.rs). These use
a separate Rust driver, the matching ABI and Bubblewrap with user namespaces.
Each invocation rebuilds the source, checks the ELF and evaluates only the
control groups named by the driver inside private Linux namespaces.

```sh
python3 -B scripts/test-sdk-controls.py --sdk "$sdk"
```

Compare the output to the [control results](../proof/sdk-control-results.csv).
These checks establish only the recorded decisions. They leave all deployment
and publication holds in force.

## Update a module

Use the `source` path in [sdk-catalogue.csv](../proof/sdk-catalogue.csv).
Edit that one source. The file `http-request-filter/module.toml` declares
the advisory, title, module, version, source profile and capabilities. It
also accepts an optional scope notice and [model attribution](../projects/README.md#model-attribution).
Keep the plain summary in the advisory README. The index and
unsigned manifests are derived files. Review any changes before replacing them.

```sh
python3 -B scripts/prepare-sdk-catalogue.py --emit-index > "$work/index.csv"
diff -u proof/sdk-catalogue.csv "$work/index.csv"
# After reviewing the differences, copy the approved index.
cp "$work/index.csv" proof/sdk-catalogue.csv
python3 -B scripts/prepare-sdk-catalogue.py --write-layouts
```

Review the expected cases and [source bindings](../proof/local-controls.csv),
update the advisory article and remove unmatched observations. Follow the
[project rendering steps](../projects/README.md#maintain-the-catalogue) and
[contributor checks](../CONTRIBUTING.md#run-the-public-check). A new source
needs fresh proof and release review. An assigned package version requires
a new version for changed bytes. Check availability for the exact version in the manifest.
