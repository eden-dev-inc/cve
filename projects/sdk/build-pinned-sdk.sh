#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if [[ $# != 2 || $1 != --compile-unsigned || $2 != /*/src/lib.rs || ! -f $2 || -L $2 ]]; then
    printf '%s\n' 'Usage: build-pinned-sdk.sh --compile-unsigned <absolute-project-src/lib.rs>' >&2
    exit 2
fi

if [[ -e patch.bin || -L patch.bin ]]; then
    printf '%s\n' 'The SDK staging directory already contains patch.bin' >&2
    exit 2
fi

compiler=$(rustup which --toolchain nightly-2026-09-17-x86_64-unknown-linux-gnu rustc)
if [[ $compiler != /* || ! -f $compiler || -L $compiler ]]; then
    printf '%s\n' 'Rustup must identify a regular, absolute compiler path' >&2
    exit 1
fi
printf '%s  %s\n' f6636ed825b134896bdbff0b433a0d064df766971b8b6610db5e18165d166aee "$compiler" |
    sha256sum --check --status

stage=$(pwd -P)
scratch=$(mktemp -d "$stage/.authored-sdk.XXXXXXXX")
cleanup() {
    rm -f -- "$scratch/sdk" "$scratch/host.rs" "$scratch/patch.rs" \
        "$scratch/libeden_gateway_remediation.rlib" "$scratch/libeden_http_sdk.rlib" "$scratch/patch.bin"
    rmdir -- "$scratch"
}
trap cleanup EXIT
ln -s -- "$stage/sdk" "$scratch/sdk"
cp -- "$2" "$scratch/patch.rs"
cp -- sdk/http1-authored-host.rs "$scratch/host.rs"

(
    cd -- "$scratch"
    flags=(--edition=2024 --target x86_64-unknown-linux-gnu
        "--remap-path-prefix=$scratch=/work" -C opt-level=3 -C panic=abort -C overflow-checks=yes)
    "$compiler" "${flags[@]}" --crate-name=eden_gateway_remediation --crate-type=rlib \
        -C embed-bitcode=yes sdk/lib.rs -o libeden_gateway_remediation.rlib
    # Keep the measured crate and its symbol names intact. Give the re-exports
    # a distinct crate identity, with the same public name in diagnostics.
    "$compiler" "${flags[@]}" --crate-name=eden_gateway_remediation --crate-type=rlib \
        -C metadata=eden-http-sdk -C embed-bitcode=yes --extern sdk=libeden_gateway_remediation.rlib \
        sdk/authoring.rs -o libeden_http_sdk.rlib
    # Charon lowers the callback with MIR optimizations disabled. Match that
    # invocation only for the final image, keeping the SDK library unchanged.
    "$compiler" "${flags[@]}" --crate-name=eden_authored_http1 --crate-type=cdylib -Zmir-opt-level=0 \
        -C lto=fat -C codegen-units=1 -C link-arg=-nostartfiles -C force-unwind-tables=no \
        -L dependency=. --extern eden_gateway_remediation=libeden_http_sdk.rlib host.rs -o patch.bin
)

ln -T -- "$scratch/patch.bin" patch.bin
