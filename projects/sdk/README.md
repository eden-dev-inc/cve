# Eden Patch SDK 1.0.0

Choose the request type by the protocol your listener handles. For an HTTP/1.0
or HTTP/1.1 callback, use the following import.

```rust
use eden_gateway_remediation::http1::Request;
```

| Protocol | Import under `eden_gateway_remediation` | Request view | Request export |
| --- | --- | --- | --- |
| HTTP/0.9 | `http09::Request` | Versionless GET on an approved endpoint, no headers or body | `eden_http_proof_remediation_v1` |
| HTTP/1.x | `http1::Request` | Incremental head and body, with `NeedMore` | `eden_http_proof_remediation_v1` |
| HTTP/2 | `http2::Request` | Decoded fields and DATA fragments | `eden_http2_remediation_v1` |
| HTTP/3 | `http3::Request` | Decoded fields and DATA fragments | `eden_http3_remediation_v1` |

The SDK version describes the authoring package. The table lists ABI 1 request
profiles. The host still chooses the transport and checks the signed profile,
export, endpoint and permissions. HTTP/2 and HTTP/3 share a view but require
different exports. An import cannot change the transport or enable edits.

## Upgrade a callback

Replace `native_http_v3::Request` with `http1::Request` or `http09::Request`.
For HTTP/3 responses and events, use `http3::Response` and `http3::Lifecycle`.
Older modules remain available with deprecation warnings. Change the imports
before building with warnings denied.

If you bind a native table directly, keep its original profile. Update all
uses of the module, including `Api`, `Input`, `VERSION` and calls to `invoke`.

| Previous path | Matching table |
| --- | --- |
| `native_http` | `http1::unary` |
| `native_http_v2` | `http1::complete` |
| `native_http_v3` | `http1::incremental` |
| `native_http_v3::proof_v1` | `http1::proof` |
| `native_http2_v1` | `http2` |
| `native_http3_v1` | `http3` |
| `native_http3_v2` | `http3::response` |
| `native_http3_v3` | `http3::lifecycle` |

`http1::incremental` keeps the separate `eden_http_remediation_v3` export.
The starter uses `http1::proof`. Native manifest version 3 stays unchanged.

## Build the included HTTP/1 example

Use Linux x86-64 GNU, Rustup with `nightly-2026-09-17`, Bash, GNU coreutils and
a C linker. In a fresh, verified SDK archive run the following offline commands.

```sh
cargo check --offline --manifest-path examples/authored-http1/Cargo.toml
./build-pinned-sdk.sh --compile-unsigned "$PWD/examples/authored-http1/src/lib.rs"
```

The second command writes an unsigned `patch.bin` once. It builds the HTTP/1
Proof V1 example only. Other transports require their own compatible host.
The compiler uses the original ABI sources and links the public names
separately. The final build retains `-Zmir-opt-level=0` for proof extraction.

## Choose the matching 1.0.0 build

Prerelease builds share version 1.0.0. Check the distribution revision and
both SHA-256 digests (archive and `release.json`) against your release record.
This build lists the four protocol names under `request_views` in `release.json`.

Use `eden patch init` and `eden patch build` with a CLI that pins this exact
archive. An earlier CLI or proof worker requires the original imports. Keep its
archive, manifest and pins for replay. Regenerate evidence for a changed source
or package even if the compiled bytes match an earlier build.
