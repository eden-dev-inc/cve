# Eden Patch SDK 1.0.0

Author native HTTP Proof V1 patches for Eden Sphinx on Linux x86-64 GNU. The
source SDK pins Rust 1.93.1 and includes the Apache-2.0 license and benign
examples.

Download the [source archive](eden-epatch-sdk-1.0.0.tar.gz) and its
[SHA-256 checksum](eden-epatch-sdk-1.0.0.tar.gz.sha256) to the same directory.

~~~sh
sha256sum --check eden-epatch-sdk-1.0.0.tar.gz.sha256
tar -xzf eden-epatch-sdk-1.0.0.tar.gz
cd eden-epatch-sdk-1.0.0
cargo check --offline
~~~

See the README in the extracted SDK for the pinned compiler recipe and the
benign Rust and Lean examples. The embedded release manifest records the exact
source revision and file digests. Before production use, verify the SDK
digest against the independently trusted signed Patch Contract and follow
its proof and admission requirements.
