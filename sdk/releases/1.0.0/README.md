# Eden Patch SDK 1.0.0

Import the request type by protocol. For an HTTP/1.0 or HTTP/1.1 callback, use

```rust
use eden_gateway_remediation::http1::Request;
```

The SDK also exposes `http09::Request`, `http2::Request` and `http3::Request`.
See the guide inside the archive to match your host and callback table.
The earlier `native_http*` paths are deprecated. Changing an import preserves
the existing binary interface and does not select a different transport.

## Try the HTTP/1.1 starter

Use a matching Eden CLI on Linux x86-64 GNU with Rustup, Bash, GNU coreutils,
a C linker and Bubblewrap. Local development requires no sign-in or license.

```sh
rustup toolchain install nightly-2026-09-17 --profile minimal
eden patch init my-patch
eden patch build my-patch
eden patch test my-patch
```

Check the archive and manifest hashes reported by the CLI against the table
below. An older CLI can download a different build of 1.0.0. Keep the SDK in
each existing project. To migrate, create a new project with a matching CLI,
copy your callback and cases into it, update the imports and rebuild. Recheck
your coverage and regenerate any evidence tied to the previous source.

After the first download, `eden patch init another-patch --offline` reuses
the verified cache. Edit `src/lib.rs` and `vectors.json` to replace the two
sample cases. Move an existing `patches/patch.bin` aside before rebuilding.
Local results are unsigned. They do not establish installed protection.

## Verify the standalone download

Download the [archive](eden-epatch-sdk-1.0.0.tar.gz), its
[checksum](eden-epatch-sdk-1.0.0.tar.gz.sha256) and the
[manifest](release.json) into one directory.

| File | SHA-256 |
| --- | --- |
| Archive | `def44899f6c666976475eadae33c494198dd44749f7cea55273e7905798dc22c` |
| Manifest | `43d48745abd33d554daa66fe23a09d14897db0ccc60caa041594bb4436aee7ac` |

```sh
sha256sum --check eden-epatch-sdk-1.0.0.tar.gz.sha256
sha256sum release.json
```

Compare both digests with your approved pins. The
[prior worker-aligned build](https://github.com/eden-dev-inc/cve/tree/ba67abc7ad90c4af7a78dda86d1859502c73140b/sdk/releases/1.0.0)
and the [earlier starter](https://github.com/eden-dev-inc/cve/tree/eba0312286e480095bbcab0d194ebd0509911288/sdk/releases/1.0.0)
remain available at their exact revisions.
