#!/usr/bin/env bash
# Reproduce the exact Proof V1 artifact for GHSA-34m4-m9fh-gqp5 from the public SDK.
set -euo pipefail
umask 077

if [[ $# != 2 ]]; then
    printf 'Usage: %s SDK_ARCHIVE NEW_ARTIFACT_PATH\n' "${0##*/}" >&2
    exit 2
fi

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
sdk_archive=$(realpath -e -- "$1")
artifact=$2
output_dir=$(realpath -e -- "$(dirname -- "$artifact")")
if [[ -e $artifact || -L $artifact ]]; then
    printf 'Artifact output already exists\n' >&2
    exit 2
fi

# Check the qualified SDK, defensive source, and compiler before use.
check_pin() {
    printf '%s  %s\n' "$1" "$2" | sha256sum --check --quiet
}

compiler=$(rustup which --toolchain 1.93.1 rustc)
toolchain=$(dirname -- "$(dirname -- "$compiler")")
check_pin dd28ea1a8065e3a477997e16b16abacfd2e166b2b57da2c1fca69b89e576e713 "$sdk_archive"
check_pin 4d660e5d32c15086ae2cb44600f2605fc5ee743c16c877cd615f744e93bade0e \
    "$source_dir/proof/ruby2shell_guard_v1.rs"
check_pin bd1875234c27f9f0c9f9c700ade69f7e83d25e368f38407d32b4b0e2cbc2426d "$compiler"

scratch=$(mktemp -d "${TMPDIR:-/tmp}/eden-ruby2shell-proof-v1.XXXXXXXX")
staged_artifact=
cleanup() {
    rm -rf -- "$scratch"
    if [[ -n $staged_artifact ]]; then
        rm -f -- "$staged_artifact"
    fi
}
trap cleanup EXIT
tar -xzf "$sdk_archive" -C "$scratch"
sdk="$scratch/eden-epatch-sdk-1.0.0"
env -u TMPDIR bash --noprofile --norc "$sdk/build-pinned-sdk.sh"
check_pin "$(cat -- "$source_dir/proof/abi-sdk-v1.sha256")" \
    "$sdk/libeden_gateway_remediation.rlib"

cp -- "$source_dir/proof/ruby2shell_guard_v1.rs" "$scratch/guard.rs"
bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL \
    --ro-bind /usr /usr --ro-bind-try /lib /lib --ro-bind-try /lib64 /lib64 \
    --ro-bind-try /etc/alternatives /etc/alternatives \
    --ro-bind "$toolchain" /tools/rust --bind "$scratch" /work --chdir /work \
    --ro-bind "$sdk/libeden_gateway_remediation.rlib" /work/libeden_gateway_remediation.rlib \
    --dev /dev --proc /proc --tmpfs /tmp --clearenv --setenv PATH /usr/bin \
    --setenv LC_ALL C --setenv TMPDIR /tmp \
    /tools/rust/bin/rustc --edition=2024 --target=x86_64-unknown-linux-gnu \
      --crate-type=cdylib --crate-name=ruby2shell_case_conversion_overflow_guard \
      -C opt-level=3 -C panic=abort -C strip=symbols -C lto=fat -C codegen-units=1 \
      -C force-unwind-tables=no -C link-arg=-nostartfiles \
      --extern eden_gateway_remediation=libeden_gateway_remediation.rlib guard.rs -o patch.bin

check_pin 89c4dd73ca80b5c229e72e7ce3d6b7f31bd706b7a2a7c9694dc986691dd808e1 "$scratch/patch.bin"
staged_artifact=$(mktemp "$output_dir/.eden-ruby2shell-artifact.XXXXXXXX")
cp -- "$scratch/patch.bin" "$staged_artifact"
ln -T -- "$staged_artifact" "$artifact"
sha256sum -- "$artifact"
