# The .epatch bundle standard

This guide covers Proof V1 releases with Eden CLI 2.22.6. See the
[previous specification](https://github.com/eden-dev-inc/cve/blob/f31e3a7bad9a0e3990289555c49396c527c7721c/docs/epatch-standard.md)
for historical context.

## From source to release

1. Set `schema_version = 1`, namespace, remediation profile and compatibility
   in `epatch.toml`. Write the package `README.md`. Package schema, release,
   ABI and Patch Contract API versions are independent.
2. For the HTTP/1 starter, `eden patch build ./my-patch --compile` writes
   an unsigned ELF to `patches/patch.bin`. Supply its producer declaration
   in `compatibility.native_manifest`. With a complete project, run
   `eden patch build ./my-patch --output runtime.tar`. The CLI computes
   artifact size and digests.
3. Obtain the qualified Runtime TAR, signed `proof.json` and matching replay
   inputs. Use `eden patch bundle prepare` to assemble the build inputs and
   statement. The proof authority signs the statement. Use
   `eden patch bundle seal` to verify the signature and
   `eden patch bundle pack` to assemble the release.

See [catalogue preparation](sdk-catalogue.md) for local builds. Historical
proofs and measurements cover only the original artifact.

## Bundle members

The Registry serves `<name>-<version>.epatch` as `application/vnd.eden.epatch`.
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
   Runtime members and their order unchanged.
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
  The patch-only variant pins the compiled SDK with
  `proof/abi-sdk-v1.sha256` instead of bundling SDK sources. Preserve the
  signed solution export in its original raw or paired gzip form.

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

Upload the Runtime TAR, build inputs and proof companion with the bundle
envelope attached. Supply target records where required. The publisher
statement, full commit URL and source attachment travel separately. The
publisher signature binds the Runtime digest, commit URL and source bytes.

Eligible publishers can use `--without-lean` for a publisher-signed Runtime
archive. The receipt reports `lean_verification: "absent"` with no evidence
tier. Independent researchers and research organizations require verified
proof. To request proof later where supported, choose `--defer-proof` and
keep the submission ID for `--pending-upload`. A pending submission has no
published version. Proof-backed releases default to Tier 1. Installation
has its own independent admission checks.

| Tier | Required evidence |
| --- | --- |
| `t1_replay` | Proof and exact-artifact replay evidence |
| `t2_installed` | A signed activation receipt tying the pinned image, effective activation, negative controls and emulator parity to one installed process |
| `t3_live_origin` | The Tier 2 receipt plus a signed reproduction pack and attestation binding the exact bundle, affected artifact and observed runs |

## Published reproduction results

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
| `bindings.json`, `README.md` | File bindings, pending release identities and results summary |

Run `python3 scripts/check-bundles.py` from the repository root.
CI uses `--base` to require evidence for new bundles. The checker compares
file digests, signature encoding, key identity and run records.
Only claim Registry Tier 3 after verification against the final
bundle, qualified image and signed installed receipt.
