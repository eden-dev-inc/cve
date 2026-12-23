# The .epatch bundle standard

[Check your CLI and SDK](../projects/README.md#check-your-tools) before building.
A proof-backed native release requires an independently qualified producer and
evidence for the exact selected profile. Local tests grant no release authority.

## From source to release

For a [local HTTP/1 project](../projects/README.md#try-the-pyjwt-example),
start with `patch.toml` and the project’s cases. No account, release
metadata, signing key or proof package is required. A direct directory
install uses its own [Service authorization](sphinx-remediation.md).

### Isolated HTTP/1 distribution

Use the [private packaging guide](../projects/README.md#optional-private-packaging)
for `http1-sdk-isolated-v1`. Complete a copy of `epatch.example.toml`,
check the in-memory Runtime digest, then preserve the exact `runtime.tar`
and `source.tar` pair. After an authorized signer provides the detached
statement, `eden patch package` verifies the statement against the
independent publisher pin and the original pair.

The isolated `release.epatch` has two members in order,
`publisher-statement.json` and `runtime.tar`. Keep `source.tar` separately
for publication and review. The signed file has no proof or evidence tier.
Neither its filename nor a missing proof selects this profile. The
declaration must select it explicitly.

### Proof-backed native distribution

The advisory’s `epatch/epatch.toml.in` and `candidate.json` describe a
separate native workflow. For this path use the following steps.

1. Set `schema_version = 1`, namespace, remediation profile and compatibility
   in `epatch.toml`. Write the package `README.md`. Package schema, release,
   ABI and Patch Contract API versions are independent.
2. Read the patch version from the project manifest. Verify that the name and version are
   available before release. Use the [public SDK producer](sdk-catalogue.md)
   to prepare unsigned source and the verified native manifest inputs.
   The [isolated CLI project](../projects/README.md) uses its own profile.
   Local build or test success never supplies native admission.
3. Obtain the qualified Runtime TAR, signed `proof.json` and matching replay
   inputs. Use `eden patch bundle prepare` to assemble the build inputs and
   statement. The proof authority signs the statement. Use
   `eden patch bundle seal` to verify the signature and
   `eden patch bundle pack` to assemble the release.

See [catalogue preparation](sdk-catalogue.md) for local builds. Proofs and measurements must identify the exact artifact.

## Bundle members

For a proof-backed bundle, the Registry serves `<name>-<version>.epatch` as `application/vnd.eden.epatch`.
The uncompressed canonical USTAR contains exactly four files in this order.

| Root member | Contents |
| --- | --- |
| `bundle.json` | Signed release statement binding the three payloads |
| `runtime.tar` | Schema 1 Runtime package with compiled patch |
| `proof.json` | Signed proof for that Runtime package |
| `build-inputs.tar` | Build and replay inputs and optional benchmark |

The four `runtime.tar` files in order under `<name>-<version>/` are
`manifest.json`, `README.md`, `LICENSE` and `patches/patch.bin`. The generated
manifest has `signatures: []`. The license file holds its license string
plus one newline.

Use regular files, mode `0644`, zero UID, GID and mtime, zero padding to
512-byte boundaries and two final zero blocks. Reject alternate encodings,
links, extra members and trailing data.

## Packaging notices

The .epatch standard and catalogue tools use [Apache-2.0](../LICENSE).
Eden-authored CVE patch code uses [MIT](../PATCH-LICENSE). Follow these
steps when packaging a new Eden-authored patch.

1. Set the patch's Cargo package license and Runtime manifest `license` to
   `MIT`. Copy the complete [MIT notice](../PATCH-LICENSE) into the patch
   source archive as `LICENSE`.
2. Include that notice in the Runtime `README.md`. The generated Runtime
   `LICENSE` contains only the identifier and a newline. Keep the four
   Runtime members and their order unchanged. The UTF-8 README, including
   the notice, must fit in 128 KiB. The local and native project generators
   include the exact patch notice automatically.
3. Verify the vendored SDK against its pinned distribution, including its
   own `LICENSE` and any notices. Keep dependencies and third-party material
   under their original terms. Review the contents of both archives before
   signing.

Previously published artifacts retain their original terms and bytes.

## Signatures and identities

The proof authority signs each envelope's canonical UTF-8 `statement` with
ML-DSA-65 (`ML_DSA_65`). Both use the same `key_id`, formed from `sha256:` and the lowercase
SHA-256 of the trusted public key in SPKI DER format. Sort keys recursively,
preserve array order and omit insignificant whitespace, BOM and trailing LF.

The `eden.patch-registry.release-bundle.v1` statement binds namespace, name,
full SemVer, artifact digest, Patch API `1.0.0` and Patch Contract digest.
The envelope contains `algorithm`, `key_id`, `signature` and `statement`.
The statement’s `files` map records `size_bytes` and `sha256` for each raw payload,
including nested TAR padding. The proof binds the Runtime archive, manifest,
artifact and profile claims. The download checksum covers the entire bundle.

## Profile variants

Match the signed Contract, ABI, export and producer to the profile and
platform. In `build-inputs.tar`, sort up to 64 nonempty files by full
relative path in ASCII order.

- **Authored HTTP/1** uses `native-http-proof-v1` and the
  `eden_http_proof_remediation_v1` export. Its single replay file,
  `proof/authored-http1.frame`, carries Rust source and both I/O and
  native execution proof terms.
- **Incremental HTTP/3** uses three replay files for the reference source,
  Lean instance and worker receipt. The catalogue selects
  `http3-native-incremental-v1` for requests. V2 adds responses and V3
  adds lifecycle callbacks. Each revision has its own ABI and Contract.
  Signed verification currently covers only the approved reference sources.
  Registry publication and activation require amd64.
- **General builds** include `README.md`, `build.sh`, `replay.sh`,
  `build-environment.json`, `runtime-config.json` and a `Cargo.lock` or
  `dependencies.lock` at the root. Use the qualified producer's exact
  `dependencies.lock`, proof and SDK inputs for Runtime-qualified builds.
  Preserve the signed solution export in its approved form.

## Optional Criterion measurements

Start with the [locked smoke example](examples/criterion/README.md).
Run `eden patch bench ./my-patch --runtime runtime.tar` only with trusted
benchmark code and the exact qualified TAR. Pass `--benchmark ./my-patch`
to `eden patch bundle prepare`. This adds `Cargo.toml`, `Cargo.lock`,
`bench.rs` and `result.json` under `benchmarks/criterion/` in
`build-inputs.tar`. The report binds the case, target, Runtime and input
digests and records wall-clock mean and median in picoseconds.

The bundle signature authenticates these author-reported measurements.
The proof inventory and Runtime package stay unchanged. Verification never
runs Criterion. Installed performance requires separate measurements.

## Verification

On Linux amd64, obtain the proof authority key and Contract digest from
independent trusted sources. For an ordinary HTTP/1 release, run

```sh
eden patch bundle verify release.epatch --proof-public-key trusted-proof-key.der \
  --contract-sha256 "$PATCH_CONTRACT_SHA256"
```

For an incremental HTTP/3 V1 release, use that profile's signed Contract,
digest and independently approved worker environment.

```sh
eden patch bundle verify release.epatch --proof-public-key trusted-proof-key.der \
  --contract-profile http3-native-incremental-v1 --signed-contract patch-contract.json \
  --contract-sha256 "$PATCH_CONTRACT_SHA256" \
  --worker-environment-sha256 "$WORKER_ENVIRONMENT_SHA256"
```

Verification authenticates bytes. Proof replay, ELF reproduction and
activation approval are separate steps.

## Publication and evidence tiers

For a proof-backed release, upload the Runtime TAR, build inputs and proof companion with the bundle
envelope attached. Supply target records where required. The publisher
statement, full commit URL and source attachment travel separately. The
publisher signature binds the Runtime digest, commit URL and source bytes.

The [isolated organization path](../skills/eden-patch-publish/SKILL.md#identify-the-publisher-and-software)
requires a Registry that explicitly accepts the selected publisher’s
detached signature and `--without-lean`. The receipt reports
`lean_verification: "absent"` and no tier. Independent researcher and
research-organization publishing require verified proof. The `research_org`
manifest value identifies an organization and cannot establish its
eligibility. Managed signing requires a proof-backed release.

Only for an eligible native profile, choose `--defer-proof` and
keep the submission ID for `--pending-upload`. A pending submission has no
published version. Proof-backed releases default to Tier 1. Installation
has its own independent admission checks.

| Tier | Required evidence |
| --- | --- |
| `t1_replay` | Proof and exact-artifact replay evidence |
| `t2_installed` | A signed activation receipt tying the pinned image, effective activation, negative controls and emulator parity to one installed process |
| `t3_live_origin` | The Tier 2 receipt plus a signed reproduction pack and attestation binding the exact bundle, affected artifact and observed runs |

## Reproduction requirements for new contributions

For [new contributions](../CONTRIBUTING.md), put these records in
`cve/<advisory>/<adapter>/evidence/`, outside the release archive.

| Files | Purpose |
| --- | --- |
| `reproduction-pack.json` | Canonical `eden.remediation.pack.v1` statement |
| `pack-signature.json`, `reproduction-pack.sig`, `public-key.spki.der` | Detached ML-DSA-65 signature, raw signature bytes and signer public key |
| `artifact-pin.json` | Affected artifact identity and fixed-release control |
| `boundary-corpus.jsonl`, `decision-vectors.json` | Boundary and control inputs with recorded decisions |
| `pre-patch-capture.json`, `post-patch-capture.json` | Observed application effects before and after remediation |
| `admission-receipt.json`, `module-decision-receipt.json` | ABI admission and per-request decisions and timings |
| `runs.json`, `observations/` | Run identifiers and digest-bound observations |
| `bindings.json`, `README.md` | File bindings, `candidate_sha256` of the exact unsigned plan, module, advisory and scope |

Run `python3 scripts/check-bundles.py` from the repository root.
CI uses `--base` to require evidence for new bundles. The checker compares
file digests, signature encoding, key identity and run records.
Only claim Registry Tier 3 after verification against the final
bundle, qualified image and signed installed receipt.
