#!/usr/bin/env bash
# Rebuild the source-bound module and exercise its Proof V1 descriptor and neutral I/O.
set -euo pipefail
umask 077
export LC_ALL=C

if [[ $# != 2 && $# != 3 ]]; then
    printf 'Usage: %s ADVISORY SDK_ARCHIVE [NEW_ABI_INPUTS_TAR]\n' "${0##*/}" >&2
    exit 2
fi

proof_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
advisory=$1
sdk_archive=$(realpath -e -- "$2")
inputs_archive=
pending_archive=
if [[ $# == 3 ]]; then
    output_dir=$(realpath -e -- "$(dirname -- "$3")")
    inputs_archive="$output_dir/$(basename -- "$3")"
    if [[ -e $inputs_archive || -L $inputs_archive ]]; then
        printf 'ABI inputs output already exists\n' >&2
        exit 2
    fi
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/eden-cve-proof-v1.XXXXXXXX")
cleanup() {
    rm -rf -- "$work"
    if [[ -n $pending_archive ]]; then
        rm -f -- "$pending_archive"
    fi
}
trap cleanup EXIT
cd -- "$work"

printf '%s  %s\n' dd28ea1a8065e3a477997e16b16abacfd2e166b2b57da2c1fca69b89e576e713 "$sdk_archive" | sha256sum --check --status
tar -xzf "$sdk_archive"
env -u TMPDIR bash --noprofile --norc eden-epatch-sdk-1.0.0/build-pinned-sdk.sh
cp -- eden-epatch-sdk-1.0.0/libeden_gateway_remediation.rlib .
compiler=$(rustup which --toolchain 1.93.1 rustc)
toolchain=$(dirname -- "$(dirname -- "$compiler")")
candidate=$(python3 - "$proof_dir" "$advisory" <<'PYTHON'
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

proof_dir = Path(sys.argv[1])
advisory = sys.argv[2]
candidates = json.loads((proof_dir / "abi-candidates.json").read_bytes())
if advisory not in candidates:
    sys.exit("No reviewed Proof V1 ABI candidate for this advisory.")
pin = candidates[advisory]
source_path = proof_dir.parent / "cve" / advisory / "http-request-filter/src/lib.rs"
source = source_path.read_bytes()
if sha256(source).hexdigest() != pin["source_sha256"]:
    sys.exit("The Rust source differs from the reviewed Proof V1 input.")

entrypoint = b"fn eden_http_remediation_v3()"
if source.count(entrypoint) != 1:
    sys.exit("The reviewed source must have one legacy HTTP entrypoint.")
source = source.replace(entrypoint, b"fn eden_http_proof_remediation_v1()")

if not pin["edit"]:
    if source.count(b"NEED_MORE | EDIT") != 1:
        sys.exit("The source does not have the reviewed edit capability declaration.")
    source = source.replace(b"NEED_MORE | EDIT", b"NEED_MORE")
    source, removed = re.subn(rb"\bEDIT,\s+", b"", source)
    if removed != 1:
        sys.exit("The source does not have the reviewed Edit capability import.")

port = pin.get("port", "standard")
helper_name = ""
if port == "boundedWindows":
    legacy = rb"\b(body|target)\.windows\(n\.len\(\)\.min\(\1\.len\(\)\)\)\.any\(\|w\| eq_ignore_case\(w, n\)\)"
    source, replaced = re.subn(legacy, rb"contains_signature(\1, n)", source)
    if replaced != 1:
        sys.exit("The source does not have one reviewed window scan.")
    helper_name = "bounded-window.rs"
elif port == "prefixBytes":
    legacy = b"target.starts_with(ROUTE)"
    if source.count(legacy) != 1:
        sys.exit("The source does not have one reviewed route-prefix comparison.")
    source = source.replace(legacy, b"prefix_matches(target, ROUTE)")
    helper_name = "byte-prefix.rs"
elif port == "boundedDecodedWindows":
    opening = b"fn contains_ci_decoded(region: &[u8], needle: &[u8]) -> bool {"
    following = b"fn find_lower("
    if source.count(opening) != 1 or source.count(following) != 1:
        sys.exit("The source does not have one reviewed decoded window scan.")
    start = source.index(opening)
    stop = source.index(following, start)
    source = source[:start] + source[stop:]
    helper_name = "bounded-decoded-window.rs"
elif port == "preferredField":
    legacy = (
        rb'    match find_value\(body, (?P<key>b"[^"\r\n]+"), 0\)\n'
        rb'        \.or_else\(\|\| find_value\(head, (?P=key), 0\)\) \{\n'
        rb'        Some\(\(s, e\)\) => value_is_attack\(&body\[s\.\.e\]\),\n'
        rb'        None => false,\n'
        rb'    \}'
    )
    replacement = (
        rb'    preferred_field(body, head, |view| find_value(view, \g<key>, 0))'
        rb'.is_some_and(value_is_attack)'
    )
    source, replaced = re.subn(legacy, replacement, source)
    if replaced != 1:
        sys.exit("The source does not have one reviewed fallback-field scan.")
    helper_name = "preferred-field.rs"
elif port == "qualifiedHeaderDeletion":
    opening = b"        let Some(at) = find_ignore_case(head, BYPASS) else {"
    closing = b"        Ok(Decision::Edit)\n"
    if source.count(opening) != 1 or source.count(closing) != 1:
        sys.exit("The source does not have one reviewed header deletion block.")
    start = source.index(opening)
    stop = source.index(closing, start) + len(closing)
    source = source[:start] + b"""        let body_start = match request.body_range() {
            Availability::Ready(range) => range.start as usize,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        let qualified_head = head.get(..body_start).ok_or(Failure)?;
        let field = BYPASS.strip_suffix(b":").ok_or(Failure)?;
        let edited = delete_matching_headers(qualified_head, field, Failure, |start, end| {
            let start = u32::try_from(start).map_err(|_| Failure)?;
            let end = u32::try_from(end).map_err(|_| Failure)?;
            edits.replace(start, end, DELETION)
        })?;
        Ok(if edited { Decision::Edit } else { Decision::Continue })
""" + source[stop:]
    helper_name = "header-deletions.rs"
elif port != "standard":
    sys.exit("Unknown Proof V1 source port.")

if helper_name:
    helper = (proof_dir / helper_name).read_bytes()
    Path(helper_name).write_bytes(helper)
    source += b"\n" + helper
    if sha256(source).hexdigest() != pin["port_source_sha256"]:
        sys.exit("The generated Rust differs from the reviewed Proof V1 port.")

Path("guard.rs").write_bytes(source)
print(pin["crate"], pin["elf_sha256"], "edit" if pin["edit"] else "no-edit", helper_name)
PYTHON
)
read -r crate elf capability helper_name <<< "$candidate"
cp -- "$proof_dir/abi-smoke.rs" .
isolated=(
    bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL
    --ro-bind /usr /usr --ro-bind-try /lib /lib --ro-bind-try /lib64 /lib64
    --ro-bind-try /etc/alternatives /etc/alternatives --dev /dev --proc /proc
    --tmpfs /tmp --clearenv --setenv PATH /usr/bin --setenv LC_ALL C --setenv TMPDIR /tmp
)
build=("${isolated[@]}" --ro-bind "$toolchain" /tools/rust --bind "$work" /work --chdir /work /tools/rust/bin/rustc)
for output in patch.bin replay.bin; do
    "${build[@]}" --edition=2024 --target=x86_64-unknown-linux-gnu \
        --crate-type=cdylib --crate-name="$crate" \
        -C opt-level=3 -C panic=abort -C strip=symbols -C lto=fat -C codegen-units=1 \
        -C force-unwind-tables=no -C link-arg=-nostartfiles \
        --extern eden_gateway_remediation=libeden_gateway_remediation.rlib guard.rs -o "$output"
done
cmp -- patch.bin replay.bin
printf '%s  %s\n' "$elf" patch.bin | sha256sum --check
imports=$(nm -D --undefined-only patch.bin)
exports=$(nm -D --defined-only --format=posix patch.bin | cut -d' ' -f 1)
if [[ -n $imports || $exports != eden_http_proof_remediation_v1 ]]; then
    printf 'The defensive ELF must export only the Proof V1 entrypoint and import no symbols.\n' >&2
    exit 1
fi
dynamic_section=$(readelf -dW patch.bin)
if [[ $dynamic_section == *"(NEEDED)"* ]]; then
    printf 'The defensive ELF unexpectedly declares a dependency.\n' >&2
    exit 1
fi
"${build[@]}" --edition=2024 --target=x86_64-unknown-linux-gnu \
    -C panic=abort --extern eden_gateway_remediation=libeden_gateway_remediation.rlib \
    abi-smoke.rs -o abi-smoke
"${isolated[@]}" --ro-bind "$work/patch.bin" /work/patch.bin \
  --ro-bind "$work/abi-smoke" /work/abi-smoke --chdir /work /work/abi-smoke "$capability"
if [[ -n $helper_name ]]; then
    "${build[@]}" --edition=2024 --test "$helper_name" -o helper-test
    "${isolated[@]}" --ro-bind "$work/helper-test" /work/helper-test /work/helper-test
fi
sha256sum guard.rs abi-smoke.rs

if [[ -n $inputs_archive ]]; then
    pending_archive=$(mktemp --tmpdir="$output_dir" .eden-cve-abi-inputs.XXXXXXXX)
    env -u TAR_OPTIONS tar --create --format=ustar --owner=0 --group=0 --numeric-owner --mtime=@0 \
        --mode=0644 --file="$pending_archive" -- guard.rs patch.bin
    ln -T -- "$pending_archive" "$inputs_archive"
fi
