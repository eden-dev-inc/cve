#!/usr/bin/env python3
"""Prepare unsigned beta schema 1 build inputs from the public catalogue, offline."""

import argparse
import csv
import io
import json
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections import Counter
from hashlib import sha256
from pathlib import Path

from catalogue_layouts import GUARD_HOLDS, layouts

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "proof/sdk-catalogue.csv"
SDK_ARCHIVE = "c0189982773c404f42495eea59b6021227454815171cee808874d2ae01d45d1c"
SDK_MANIFEST = "d22268e356d52b6baf56b82c52b54a786a2a1b5d1dbbae592811e91a3a76d0bd"
PROOF = "native-http-proof-v1"
HTTP3 = "http3-native-incremental-v1"
SYMBOLS = {PROOF: "eden_http_proof_remediation_v1", HTTP3: "eden_http3_remediation_v1"}
ADVISORY = re.compile(r"CVE-\d{4}-\d{4,}|GHSA-(?:[0-9a-z]{4}-){2}[0-9a-z]{4}")
PORT = runpy.run_path(str(ROOT / "scripts/gen-epatch-layouts.py"))["port_source"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def read_file(path):
    require(path.is_file() and not path.is_symlink() and path.resolve() == path,
            f"expected a regular file at {path.relative_to(ROOT) if path.is_relative_to(ROOT) else path.name}")
    return path.read_bytes()


def authored(port, edit):
    """Keep the reviewed guard and appended helpers. The SDK owns the FFI and panic handler."""
    text = port.decode()
    head, marker, tail = text.partition("static API: Api = Api {")
    require(marker and tail.count("#[panic_handler]") == 1, "unknown host adapter")
    api, panic = tail.split("#[panic_handler]")
    body = re.fullmatch(
        r"\s*fn panic\(_information: &PanicInfo<'_>\) -> ! \{\s*"
        r"loop \{\s*core::hint::spin_loop\(\);\s*\}\s*\}(.*)", panic, re.S)
    require(body is not None, "unexpected panic handler")
    guards = re.findall(r"impl RemediationModule<Request<'_>> for (\w+) \{", head)
    require(len(guards) == 1 and f"http::invoke(&{guards[0]}, input, sink, output)" in api,
            "unexpected callback wiring")
    decisions = "CONTINUE | REFUSE | NEED_MORE" + (" | EDIT" if edit else "")
    for field, value in (("capabilities", decisions), ("state_bytes", "0"), ("required_inputs", "0")):
        require(re.findall(rf"^\s*{field}: (.*),$", api, re.M) == [value],
                f"unexpected {field}")
    # Only replace the legacy adapter imports. Keep module docs and local helpers.
    imports = (
        "use eden_gateway_remediation::message::Availability;\n"
        "use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, "
        "NEED_MORE, REFUSE, RemediationModule" + (", EDIT" if edit else "") + "};\n"
        "use eden_gateway_remediation::native_http_v3::Request;\n\n"
        "pub const STATE_BYTES: u32 = 0;\n"
        f"pub const DECISIONS: u64 = {decisions};\n"
        "pub const REQUIRED_INPUTS: u64 = 0;"
    )
    head, count = re.subn(
        r"#!\[no_std\]\s+use core::mem::size_of;\s+use core::panic::PanicInfo;\s+"
        r"use eden_gateway_remediation::message::\{Availability, MessageInput\};\s+"
        r"use eden_gateway_remediation::module::\{[\w,\s]+\};\s+"
        r"use eden_gateway_remediation::native_http_v3::\{self as http, Api, Input, Request\};",
        imports, head)
    require(count == 1, "unexpected adapter imports")
    # These four immutable slice reads are ordinary data, never device memory.
    for item in ("haystack[i + j]", "needle[j]", "target[k]", "ROUTE[k]"):
        head = head.replace("unsafe { core::ptr::read_volatile(&" + item + ") }", item)
    callback = (
        "pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {\n"
        f"    {guards[0]}.evaluate(request, edits)\n"
        "}"
    )
    return (head.rstrip() + "\n\n" + callback + body[1]).encode()


def local_comparisons(source):
    """Lower the catalogue's slice comparisons without introducing libc imports."""
    code, tests, suffix = source.partition(b"#[cfg(test)]")
    revised = code.replace(b".starts_with(", b".has_prefix(").replace(b".ends_with(", b".has_suffix(")
    revised = revised.replace(b"if value == LOOPBACK {", b"if value.equal_bytes(LOOPBACK) {")
    for buf, key, at in ((b"haystack", b"needle", b"at"), (b"haystack", b"needle", b"i"),
                         (b"hay", b"PARAM", b"i"), (b"src", b"key", b"i")):
        window = buf + b"[" + at + b".." + at + b" + " + key + b".len()]"
        revised = revised.replace(b"&" + window + b" == " + key, window + b".equal_bytes(" + key + b")")
    revised = re.sub(rb'&target\[\.\.(t_end|q_at|pend)\] != (ROUTE|b"[^"\n]+")',
                     rb'!target[..\1].equal_bytes(\2)', revised)
    if revised == code:
        return source
    return revised + tests + suffix + b"\n" + read_file(ROOT / "proof/local-byte-comparison.rs")


def candidate_version(semver, *, historical):
    """Propose the next patch number without changing a historical release."""
    require(isinstance(semver, str) and re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", semver),
            "expected a stable patch.semver")
    require(not historical or semver == "1.0.0", "unexpected historical source version")
    prefix, _, number = semver.rpartition(".")
    return f"{prefix}.{int(number) + 1}"


def revised_guard(adapter, source, mask, version, profile, revision):
    """Anchor a replacement to the exact derived SDK source it supersedes."""
    path = adapter / "epatch/guard.rs"
    if revision is None:
        require(not (path.exists() or path.is_symlink()), "unregistered SDK guard")
        return source, mask, version
    require(isinstance(revision, dict) and set(revision) == {
        "supersedes_sha256", "version", "required_capabilities"
    }, "invalid SDK revision fields")
    require(revision["supersedes_sha256"] == digest(source), "wrong superseded SDK source")
    require(revision["version"] == candidate_version(version, historical=False),
            "expected the next SDK candidate version")
    # A semantic HTTP/3 adapter can add the missing incomplete-input
    # declaration. A revision never grants new edit rights.
    revised_mask = revision["required_capabilities"]
    allowed = {mask, mask | 8} if profile == HTTP3 else {mask}
    require(type(revised_mask) is int and revised_mask in allowed, "invalid capability change")
    revised = read_file(path)
    require(revised != source, "unchanged SDK revision")
    return revised, revised_mask, revision["version"]


def candidate(adapter, pin, status, revision=None):
    """Bind a build to the actual protocol and reviewed source, independent of release history."""
    advisory = adapter.parent.name
    metadata = tomllib.loads(read_file(adapter / "patch.toml").decode())
    patch, eden = metadata["patch"], metadata["eden"]
    cargo = tomllib.loads(read_file(adapter / "Cargo.toml").decode())["package"]
    require(patch["advisory"] == advisory and patch["semver"] == cargo["version"]
            and patch["module"] == cargo["name"], "unexpected identity")
    original = read_file(adapter / "src/lib.rs")
    source = original
    if pin is not None:
        require(digest(original) == pin["source_sha256"], "source differs from reviewed input")
        require(eden["protocol"] == "native-http-v3" and
                eden["entry-point"] == "eden_http_remediation_v3", "unexpected legacy ABI")
        port, error = PORT(original, pin)
        require(not error, error)
        guards = list((adapter / "epatch/proof").glob("*_guard_v1.rs"))
        require(len(guards) == 1 and read_file(guards[0]) == port, "reviewed port differs from layout")
        source = authored(port, pin["edit"])
        profile = PROOF
        mask = 15 if pin["edit"] else 11
    else:
        profiles = {PROOF: PROOF, "native-http3-semantic-v1": HTTP3}
        require(eden["protocol"] in profiles, "unsupported transport")
        profile = profiles[eden["protocol"]]
        mask = eden["required-capabilities"]
        require(eden["entry-point"] == SYMBOLS[profile], "protocol and export disagree")

    require(type(mask) is int and mask in (3, 11, 15), "unrecognized capability declaration")
    # Reproduce the original SDK port before consulting any replacement.
    # Revised guards are already SDK sources. Never rewrite their bytes.
    if pin is not None or advisory == "CVE-2026-0342":
        source = local_comparisons(source)
    version = candidate_version(patch["semver"], historical=pin is not None)
    source, mask, version = revised_guard(adapter, source, mask, version, profile, revision)
    decisions = "CONTINUE | REFUSE" + (" | NEED_MORE" if mask & 8 else "") + (" | EDIT" if mask & 4 else "")
    for decl in ("STATE_BYTES: u32 = 0", "REQUIRED_INPUTS: u64 = 0", f"DECISIONS: u64 = {decisions}"):
        require(f"pub const {decl};".encode() in source, "callback requirements differ from manifest")
    if profile == PROOF:
        require(source.count(b"pub fn evaluate(") == 1 and b"unsafe {" not in source
                and b"no_mangle" not in source, "expected a safe authored callback")
    else:
        require(source.count(b'pub extern "C" fn eden_http3_remediation_v1()') == 1
                and b"native_http3_v1::" in source and b"capabilities: DECISIONS," in source,
                "expected the HTTP/3 semantic adapter")
    row = dict(advisory=advisory, module=patch["module"],
               candidate_version=version,
               migration=status, schema_version=1, profile=profile, abi_version=1,
               entrypoint=SYMBOLS[profile], required_capabilities=mask,
               original_sha256=digest(original), source_sha256=digest(source))
    return row, source


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "duplicate input key")
    return fields


def catalogue():
    pins = json.loads(read_file(ROOT / "proof/abi-candidates.json"), object_pairs_hook=unique_fields)
    revisions = json.loads(read_file(ROOT / "proof/sdk-revisions.json"), object_pairs_hook=unique_fields)
    require(isinstance(revisions, dict) and all(isinstance(r, dict) for r in revisions.values()),
            "invalid SDK revision index")
    ledger = list(csv.DictReader(io.StringIO(read_file(ROOT / "docs/epatch-migration.csv").decode())))
    statuses = {r["advisory"]: r["qualification_status"] for r in ledger}
    require(len(ledger) == len(statuses) and pins.keys() == statuses.keys(),
            "migration rows and reviewed inputs disagree")
    records = {}
    errors = []
    for folder in sorted((ROOT / "cve").iterdir()):
        if not folder.is_dir():
            continue
        advisory = folder.name
        try:
            require(ADVISORY.fullmatch(advisory) and not folder.is_symlink(), "unexpected catalogue directory")
            adapter = folder / "http-request-filter"
            require(list(folder.glob("*-filter")) == [adapter], "missing or unknown adapter")
            records[advisory] = candidate(adapter, pins.get(advisory), statuses.get(advisory, "unlisted"),
                                          revisions.get(advisory))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"{advisory}: {exc}")
    expected = pins.keys() | revisions.keys() | GUARD_HOLDS.keys()
    errors.extend(f"{name}: missing directory" for name in sorted(expected - records.keys())
                  if not (ROOT / "cve" / name).is_dir())
    require(not errors, "\n".join(errors))
    require(bool(records), "empty catalogue")
    return records


def index_bytes(records):
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=next(iter(records.values()))[0], lineterminator="\n")
    writer.writeheader()
    writer.writerows(row for row, _ in records.values())
    return stream.getvalue().encode()


def sdk_files(archive):
    """Read only the allowlisted archive. Never follow archive links or extract paths."""
    require(archive.is_file() and archive.stat().st_size == 40087, "wrong SDK archive size")
    raw = archive.read_bytes()
    require(digest(raw) == SDK_ARCHIVE, "wrong SDK archive digest")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for member in tar:
            path = Path(member.name)
            require(member.isfile() and path.parts[0] == "eden-epatch-sdk-1.0.0"
                    and ".." not in path.parts, "unexpected SDK archive entry")
            relative = str(path.relative_to(path.parts[0]))
            require(relative not in files, "duplicate SDK member")
            files[relative] = tar.extractfile(member).read()
    require(digest(files["release.json"]) == SDK_MANIFEST, "wrong SDK manifest")
    release = json.loads(files["release.json"])
    require(files.keys() - {"release.json"} == release["files"].keys(), "SDK file list changed")
    for name, pin in release["files"].items():
        require(len(files[name]) == pin["size_bytes"] and digest(files[name]) == pin["sha256"],
                f"SDK member mismatch in {name}")
    return files


def candidate_bytes(row):
    """Serialize the unsigned build plan shared by the advisory and SDK project."""
    plan = dict(row, sdk_archive_sha256=SDK_ARCHIVE, sdk_manifest_sha256=SDK_MANIFEST,
                stage="request", required_inputs=0, state_bytes=0, signed=False)
    if row["advisory"] in GUARD_HOLDS:
        plan["guard_hold"] = GUARD_HOLDS[row["advisory"]]
    return (json.dumps(plan, indent=2, sort_keys=True) + "\n").encode()


def materialize(root, row, source, files):
    """Write a build project. Publisher and package authority remain outside this tree."""
    require(digest(source) == row["source_sha256"], "materialized SDK source digest mismatch")
    project = root / row["advisory"]
    (project / "src").mkdir(parents=True)
    (project / "patches").mkdir()
    (project / "src/lib.rs").write_bytes(source)
    advisory = ROOT / "cve" / row["advisory"]
    template = read_file(advisory / "http-request-filter/epatch/epatch.toml.in")
    (project / "epatch.toml.in").write_bytes(template)
    metadata = tomllib.loads(template.decode())
    hold = GUARD_HOLDS.get(row["advisory"])
    limits = ""
    if hold or (advisory / "http-request-filter/epatch/guard.rs").exists():
        # Preserve the human-readable scope when a project leaves the repo.
        notes = read_file(advisory / "http-request-filter/epatch/guard.md").decode()
        limits = "\n#" + notes.replace("](guard.rs)", "](src/lib.rs)").replace(
            "](../src/lib.rs)", "](src/lib.rs)")
    (project / "README.md").write_text(
        f"# {metadata['title']} ({metadata['advisory']})\n\n{metadata['summary']}\n"
        + (f"\n**Offline compatibility only. Do not deploy.** {hold}\n" if hold else "")
        + limits,
        encoding="utf-8",
    )
    for filename, data in files.items():
        target = project / "sdk" / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    (project / "rust-toolchain.toml").write_bytes(files["rust-toolchain.toml"])
    cargo = files["examples/authored-http1/Cargo.toml"].decode()
    cargo = cargo.replace('path = "../.."', 'path = "sdk"')
    # The vendored SDK is a path dependency with its own workspace root.
    cargo = cargo.replace('[workspace]\n', '[workspace]\nexclude = ["sdk"]\n')
    # Only the outer patch crate uses the catalogue's MIT license.
    cargo = cargo.replace('license = "Apache-2.0"\n', '')
    cargo = cargo.replace('[package]\n', '[package]\nlicense = "MIT"\n')
    cargo = cargo.replace('"eden-authored-http1-example"', json.dumps(row["module"]))
    cargo = cargo.replace('"0.1.0"', json.dumps(row["candidate_version"]))
    if row["profile"] == HTTP3:
        cargo += '\n[lib]\ncrate-type = ["cdylib"]\n\n[profile.release]\npanic = "abort"\n'
    (project / "Cargo.toml").write_text(cargo)
    (project / "candidate.json").write_bytes(candidate_bytes(row))
    return project


def verify_index(records):
    expected = index_bytes(records)
    current = read_file(INDEX)
    if expected != current:
        old = {r["advisory"]: r for r in csv.DictReader(io.StringIO(current.decode()))}
        new = {r["advisory"]: r for r in csv.DictReader(io.StringIO(expected.decode()))}
        changed = sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))
        raise ValueError("stale SDK catalogue entries: " + (", ".join(changed) or "row order or duplicate"))


def run(args, cwd):
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    require(result.returncode == 0, f"{args[0]} failed\n{result.stderr[-1200:]}")
    return result.stdout


def compile_http3(project, scratch, release, compiler):
    """Check the complete HTTP/3 module against the SDK without an HTTP/1 wrapper."""
    flags = [compiler, "--edition=2024", "--target", release["target"],
             f"--remap-path-prefix={project}=/work", "-C", "opt-level=3",
             "-C", "panic=abort", "-C", "overflow-checks=yes"]
    library = scratch / "libeden_gateway_remediation.rlib"
    run(flags + ["--crate-name=eden_gateway_remediation", "--crate-type=rlib",
                 "-C", "embed-bitcode=yes", "sdk/sdk/lib.rs", "-o", library], project)
    run(flags + ["--crate-name=eden_http3", "--crate-type=cdylib", "-C", "lto=fat",
                 "-C", "codegen-units=1", "-C", "link-arg=-nostartfiles",
                 "-C", "force-unwind-tables=no", "--extern", f"eden_gateway_remediation={library}",
                 "src/lib.rs", "-o", scratch / "patch.bin"], project)


def inspect_elf(artifact, entrypoint):
    """Inspect inert output without loading it or resolving imports."""
    data = artifact.read_bytes()
    require(data[:7] == b"\x7fELF\x02\x01\x01" and data[16:20] == b"\x03\x00\x3e\x00",
            "expected a little-endian x86-64 ELF shared object")
    defined = run(["nm", "-D", "--defined-only", artifact], artifact.parent)
    imported = run(["nm", "-D", "--undefined-only", artifact], artifact.parent)
    require([line.split()[-2:] for line in defined.splitlines()] == [["T", entrypoint]],
            "unexpected exports")
    require(not imported.strip(), f"unexpected imports {imported.strip()}")
    return digest(data)


def sdk_compiler(release, root):
    """Resolve the local compiler without installing a toolchain."""
    toolchain = release["rust_version"] + "-" + release["target"]
    compiler = Path(run(["rustup", "which", "--toolchain", toolchain, "rustc"], root).strip())
    require(compiler.is_absolute() and not compiler.is_symlink()
            and digest(compiler.read_bytes()) == release["rustc_sha256"],
            "compiler differs from the SDK pin")
    return compiler


def compile_all(root, records, release):
    """Build with the verified HTTP/1 recipe or run the independent HTTP/3 compatibility check."""
    compiler = sdk_compiler(release, root)
    failures = []
    with (root / "build-results.csv").open("x", newline="") as report:
        writer = csv.writer(report)
        writer.writerow(["advisory", "profile", "source_sha256", "unsigned_elf_sha256", "result"])
        for name, (row, _) in records.items():
            project = root / name
            fields = [name, row["profile"], row["source_sha256"]]
            try:
                with tempfile.TemporaryDirectory(dir=project) as temp:
                    scratch = Path(temp)
                    if row["profile"] == PROOF:
                        shutil.copytree(project / "sdk", scratch, dirs_exist_ok=True)
                        run(["bash", "build-pinned-sdk.sh", "--compile-unsigned",
                             project / "src/lib.rs"], scratch)
                    else:
                        compile_http3(project, scratch, release, compiler)
                    artifact = scratch / "patch.bin"
                    sha = inspect_elf(artifact, row["entrypoint"])
                    artifact.rename(project / "patches/patch.bin")
                writer.writerow(fields + [sha, "unsigned"])
            except (OSError, ValueError) as exc:
                failures.append(f"{name}: {exc}")
                writer.writerow(fields + ["", "failed"])
            report.flush()
    require(not failures, "\n".join(failures))
    print(f"Checked {len(records)} unsigned ELF files for architecture, export and zero imports.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emit-index", action="store_true", help="write proposed CSV to stdout for review")
    parser.add_argument("--write-layouts", action="store_true",
                        help="regenerate unsigned plans, Runtime templates and marked adapter sections")
    parser.add_argument("--output", type=Path, help="new directory outside this checkout")
    parser.add_argument("--sdk", type=Path, help="local copy of the pinned SDK archive")
    parser.add_argument("--advisory", help="materialize only this advisory after verifying all inputs")
    parser.add_argument("--compile", action="store_true", help="build unsigned modules and check ELF symbols")
    args = parser.parse_args()
    if bool(args.output) != bool(args.sdk) or ((args.compile or args.advisory) and not args.output):
        parser.error("materialization requires both --sdk and --output")
    if args.write_layouts and (args.output or args.emit_index):
        parser.error("regenerate layouts separately from indexing and materialization")
    if args.emit_index and args.output:
        parser.error("review the index separately before materializing projects")
    try:
        records = catalogue()
        if args.emit_index:
            sys.stdout.buffer.write(index_bytes(records))
            return
        verify_index(records)
        changed = layouts(ROOT, records, candidate_bytes, HTTP3, write=args.write_layouts)
        if changed:
            print(f"Updated {changed} catalogue files.")
        counts = Counter(row["profile"] for row, _ in records.values())
        print(f"Verified {len(records)} SDK inputs ({counts[PROOF]} HTTP/1, {counts[HTTP3]} HTTP/3).")
        if not args.output:
            return
        if args.advisory:
            require(args.advisory in records, "unknown advisory")
            records = {args.advisory: records[args.advisory]}
        output = args.output.resolve()
        require(not output.is_relative_to(ROOT), "choose an output outside the checkout")
        require(not args.output.is_symlink() and not output.exists(), "output must be new")
        files = sdk_files(args.sdk)
        output.mkdir(mode=0o700)
        for row, source in records.values():
            materialize(output, row, source, files)
        held = records.keys() & GUARD_HOLDS.keys()
        if held:
            print(f"Offline checks only. Do not deploy these guards: {', '.join(sorted(held))}.")
        if args.compile:
            compile_all(output, records, json.loads(files["release.json"]))
        print(f"Prepared {len(records)} unsigned projects. No release was registered.")
    except (OSError, ValueError, KeyError, tarfile.TarError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
