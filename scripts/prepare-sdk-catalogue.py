#!/usr/bin/env python3
"""Prepare unsigned beta schema 1 build inputs from the public catalogue, offline."""

import argparse
import csv
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections import Counter
from hashlib import sha256
from pathlib import Path

from catalogue_layouts import (
    EDIT_PROJECTS, GUARD_HOLDS, WITHDRAWN, current_source, eligibility, layouts, project_name, read_module, runtime_readme,
)
from catalogue_sdk import SDK_ARCHIVE, SDK_ARCHIVE_BYTES, SDK_MANIFEST, sdk_version
from epatch_inventory_identity import MIGRATION, SUPPLEMENT

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "proof/sdk-catalogue.csv"
PROOF = "native-http-proof-v1"
HTTP3 = "http3-native-incremental-v1"
SYMBOLS = {PROOF: "eden_http_proof_remediation_v1", HTTP3: "eden_http3_remediation_v1"}
ADVISORY = re.compile(r"CVE-\d{4}-\d{4,}|GHSA-(?:[0-9a-z]{4}-){2}[0-9a-z]{4}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def read_file(path):
    require(path.is_file() and not path.is_symlink() and path.resolve() == path,
            f"expected a regular file at {path.relative_to(ROOT) if path.is_relative_to(ROOT) else path.name}")
    return path.read_bytes()


def candidate(adapter, status, root=ROOT):
    """Read the single maintained callback for this module and validate the protocol."""
    advisory = adapter.parent.name
    metadata = read_module(adapter)
    fields = {"advisory", "module", "title", "version", "profile", "required_capabilities"}
    require(set(metadata) - {"notice", "generation_models"} == fields and metadata["advisory"] == advisory,
            "expected module identity and exact capability fields")
    notice = metadata.get("notice", "")
    require(isinstance(notice, str) and notice == notice.strip() and notice.isprintable(),
            "expected a plain text notice")
    version = metadata["version"]
    require(isinstance(version, str) and re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version),
            "expected a stable patch version")
    profile = metadata["profile"]
    require(profile in SYMBOLS, "unrecognized source profile")
    mask = metadata["required_capabilities"]
    require(type(mask) is int and mask in ((3, 11) if profile == HTTP3 else (3, 11, 15)),
            "unrecognized capability declaration")
    row = dict(advisory=advisory, module=metadata["module"], candidate_version=version,
               migration=status, schema_version=1, profile=profile, abi_version=1,
               entrypoint=SYMBOLS[profile], required_capabilities=mask, notice=notice)
    title = metadata["title"]
    require(isinstance(title, str) and title.isprintable() and
            re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-") == project_name(row),
            "expected a title matching the reserved module name")
    # Load the reviewed editor from its canonical project before checking its digest.
    location = current_source(row, "local" if advisory in EDIT_PROJECTS else eligibility(row)[0])
    source = read_file(root / location)
    require(b"native_http" not in source, "use the protocol SDK for the current callback")
    decisions = "CONTINUE | REFUSE" + (" | NEED_MORE" if mask & 8 else "") + (" | EDIT" if mask & 4 else "")
    for decl in ("STATE_BYTES: u32 = 0", "REQUIRED_INPUTS: u64 = 0", f"DECISIONS: u64 = {decisions}"):
        require(f"pub const {decl};".encode() in source, "callback requirements differ from manifest")
    if profile == PROOF:
        require(b"eden_gateway_remediation::http1::Request" in source
                and source.count(b"pub fn evaluate(") == 1 and b"unsafe {" not in source
                and b"no_mangle" not in source, "expected a safe authored callback")
    else:
        require(source.count(b'pub extern "C" fn eden_http3_remediation_v1()') == 1
                and b"eden_gateway_remediation::http3::" in source and b"capabilities: DECISIONS," in source,
                "expected the HTTP/3 semantic adapter")
    row.update(source=location.as_posix(), source_sha256=digest(source))
    require(current_source(row, eligibility(row)[0]) == location, "unexpected source location")
    return row, source


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "duplicate input key")
    return fields


def catalogue():
    reservations = json.loads(read_file(ROOT / "cve/patch-titles.json"), object_pairs_hook=unique_fields)
    require(isinstance(reservations, dict) and len(reservations) == len(set(reservations.values())),
            "duplicate reservation for an advisory")
    ledger = [row for path in (MIGRATION, SUPPLEMENT)
              for row in csv.DictReader(io.StringIO(read_file(path).decode()))]
    statuses = {r["advisory"]: r["qualification_status"] for r in ledger}
    require(len(ledger) == len(statuses) and all(statuses.values()), "invalid migration rows")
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
            row, source = candidate(adapter, statuses.get(advisory))
            require(reservations.get(row["module"]) == advisory, "missing or mismatched title reservation")
            records[advisory] = row, source
        except (OSError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"{advisory}: {exc}")
    expected = set(reservations.values()) | statuses.keys() | GUARD_HOLDS.keys() | WITHDRAWN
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
    require(archive.is_file() and archive.stat().st_size == SDK_ARCHIVE_BYTES, "wrong SDK archive size")
    raw = archive.read_bytes()
    require(digest(raw) == SDK_ARCHIVE, "wrong SDK archive digest")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for member in tar:
            path = Path(member.name)
            require(member.isfile() and path.parts[0] == f"eden-epatch-sdk-{sdk_version()}"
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
                stage="request", required_inputs=0, state_bytes=0, signed=False, eligibility=eligibility(row)[0])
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
    state, next_step = eligibility(row)
    info = advisory / "http-request-filter/epatch/guard.md"
    notes = ""
    if info.exists():
        notes = "\n#" + re.sub(r"\]\([^)]+lib\.rs\)", "](src/lib.rs)", read_file(info).decode())
    limits = [] if state == "local" else [next_step]
    if state == "withdrawn" or row["advisory"] in GUARD_HOLDS:
        limits.insert(0, "**Do not deploy.**")
    if row["migration"] == "blocked":
        limits.insert(0, "**Release held.**")
    if row["notice"]:
        limits.append(row["notice"])
    notice = read_file(ROOT / "PATCH-LICENSE")
    about = (f"# {metadata['title']} ({metadata['advisory']})\n\n{metadata['summary']}\n\n"
             + "Unsigned SDK build. " + " ".join(limits) + "\n" + notes)
    module = read_module(advisory / "http-request-filter")
    (project / "README.md").write_bytes(runtime_readme(about, notice, models=module.get("generation_models")))
    (project / "LICENSE").write_bytes(notice)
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


def compile_authoring(flags, sdk, scratch, cwd):
    """Link the public request views over the SDK's unchanged ABI crate."""
    core = scratch / "libeden_gateway_remediation.rlib"
    views = scratch / "libeden_http_sdk.rlib"
    common = flags + ["--crate-name=eden_gateway_remediation", "--crate-type=rlib",
                      "-C", "embed-bitcode=yes"]
    run(common + [sdk / "lib.rs", "-o", core], cwd)
    run(common + ["-C", "metadata=eden-http-sdk", "--extern", f"sdk={core}",
                  sdk / "authoring.rs", "-o", views], cwd)
    return ["-L", f"dependency={scratch}", "--extern", f"eden_gateway_remediation={views}"]


def compile_http3(project, scratch, release, compiler):
    """Check the complete HTTP/3 module against the SDK without an HTTP/1 wrapper."""
    flags = [compiler, "--edition=2024", "--target", release["target"],
             f"--remap-path-prefix={project}=/work", "-C", "opt-level=3",
             "-C", "panic=abort", "-C", "overflow-checks=yes"]
    authoring = compile_authoring(flags, Path("sdk/sdk"), scratch, project)
    run(flags + ["--crate-name=eden_http3", "--crate-type=cdylib", "-C", "lto=fat",
                 "-C", "codegen-units=1", "-C", "link-arg=-nostartfiles",
                 "-C", "force-unwind-tables=no", *authoring,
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
        held = records.keys() & (GUARD_HOLDS.keys() | WITHDRAWN)
        if held:
            print(f"Offline checks only. Do not deploy these guards: {', '.join(sorted(held))}.")
        if args.compile:
            compile_all(output, records, json.loads(files["release.json"]))
        print(f"Prepared {len(records)} unsigned projects. No release was registered.")
    except (OSError, ValueError, KeyError, tarfile.TarError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
