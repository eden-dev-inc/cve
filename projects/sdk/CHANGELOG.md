# Eden Patch SDK changelog

## Unreleased (1.0.0)

- Import requests through `http09`, `http1`, `http2` or `http3`. The old `native_http*` modules are deprecated. Existing imports still compile. Use `http3::response` and `http3::lifecycle` for the corresponding callback tables. Binary profiles are unchanged (EDEN-4807, !4137).

## Earlier 1.0.0 builds

- Match the HTTP/1 proof worker's Rust compiler setting for the final Linux amd64 image. Previous builds retain their original SDK and proof identities. EDEN-4733.
- Add the authored HTTP/1 Proof V1 starter and its pinned Linux amd64 compiler recipe. EDEN-4386.
