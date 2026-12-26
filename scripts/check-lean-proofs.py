#!/usr/bin/env python3
"""Validate reviewed protocol SDK proof inputs and replay them only on request."""

import argparse
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import re
import runpy
import subprocess
import tarfile
from tempfile import NamedTemporaryFile, TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
SDK = runpy.run_path(str(ROOT / "scripts/prepare-sdk-catalogue.py"))

# A review must pin the entire plan (including source and both SDK identities),
# ordered Lean module digests, and expected axiom reports for each theorem.
# Local builds, control results and generated plans cannot confer this review.
REVIEWED = {}


def replay_sources(name, records):
    """Resolve one closed set of reviewed source files before starting Lean."""
    if name not in REVIEWED or name not in records:
        raise ValueError(f"{name}: no reviewed Lean binding for this SDK source")
    plan_sha, modules, reports = REVIEWED[name]
    row, source = records[name]
    plan = SDK["candidate_bytes"](row)
    if sha256(plan).hexdigest() != plan_sha or sha256(source).hexdigest() != row["source_sha256"]:
        raise ValueError(f"{name}: proof does not match the SDK build plan")
    proof = ROOT / "cve" / name / "http-request-filter/proof"
    if (len(modules) < 2 or "RequestReadiness" not in modules or "CatalogueProofs" in modules
            or not reports or {p.name for p in proof.iterdir()} != {f"{m}.lean" for m in modules}):
        raise ValueError(f"{name}: incomplete or unexpected Lean inputs")
    inputs = {}
    for module, digest in modules.items():
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", module):
            raise ValueError(f"{name}: invalid Lean module name")
        contents = SDK["read_file"](proof / f"{module}.lean")
        if sha256(contents).hexdigest() != digest or not contents.startswith(b"prelude\n"):
            raise ValueError(f"{name}: changed proof module {module}")
        inputs[module] = contents
    readiness = inputs["RequestReadiness"]
    if (f'"{row["source_sha256"]}"'.encode() not in readiness
            or b"theorem requestReadiness" not in readiness):
        raise ValueError(f"{name}: requestReadiness must bind the current source")
    imports = "".join(f"import {module}\n" for module in inputs)
    audit = "".join(f"#print axioms {theorem}\n" for theorem in reports)
    inputs["CatalogueProofs"] = ("prelude\n" + imports + audit).encode()
    return inputs, reports


def source_proofs(records):
    """Reject a stale, unregistered or missing source binding in the checkout."""
    found = {p.parent.parent.name for p in (ROOT / "cve").glob("*/http-request-filter/proof")}
    if found != REVIEWED.keys():
        raise ValueError(f"Check Lean registrations for {sorted(found ^ REVIEWED.keys())}")
    for advisory in sorted(found):
        replay_sources(advisory, records)
    return found


def save_proof_sources(path, inputs, reports, toolchain):
    """Write a deterministic, source-only tar after replay, creating a new archive exclusively."""
    files = {f"{module}.lean": contents for module, contents in inputs.items()}
    files["lean-toolchain"] = toolchain
    files["module-order.txt"] = "".join(f"{module}\n" for module in inputs).encode("utf-8")
    files["theorem-axioms.txt"] = "".join(f"{report}\n" for report in reports.values()).encode("utf-8")
    with NamedTemporaryFile(dir=path.parent) as pending:
        with tarfile.open(fileobj=pending, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, contents in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(contents)
                archive.addfile(member, BytesIO(contents))
        pending.flush()
        os.link(pending.name, path)


def replay(lean_bin, records, advisory, proof_sources):
    """Fresh-kernel replay of the checked scope, optionally saving its portable Lean inputs."""
    inputs, reports = replay_sources(advisory, records)
    lean = lean_bin / "lean"
    checker = lean_bin / "leanchecker"
    toolchain = (ROOT / "proof/lean-toolchain").read_bytes()
    version = toolchain.decode("ascii").strip().split(":v")[1]
    actual_version = subprocess.check_output([lean, "--version"], text=True)
    if not actual_version.startswith(f"Lean (version {version},"):
        raise ValueError(f"expected Lean {version}")
    with TemporaryDirectory(prefix="eden-catalogue-lean-") as directory:
        work = Path(directory)
        for module, contents in inputs.items():
            (work / f"{module}.lean").write_bytes(contents)
        env = dict(os.environ, LEAN_PATH=directory,
                   PATH=os.pathsep.join((str(lean_bin), os.defpath)))
        for module in inputs:
            if module == "CatalogueProofs":
                break
            subprocess.run(
                [lean, "-DwarningAsError=true", "-o", f"{module}.olean", f"{module}.lean"],
                cwd=work, env=env, check=True,
            )
        result = subprocess.run(
            [lean, "-DwarningAsError=true", "-o", "CatalogueProofs.olean", "CatalogueProofs.lean"],
            cwd=work, env=env, text=True, stdout=subprocess.PIPE,
        )
        if result.returncode:
            raise ValueError("\n".join(line for line in result.stdout.splitlines()
                                       if line and not line.startswith("'")))
        expected = set(reports.values())
        observed = set(result.stdout.splitlines())
        if observed != expected:
            differences = "\n".join(sorted(observed - expected or expected - observed))
            raise ValueError(f"proof axiom audit differs from expectations:\n{differences}")
        for module in inputs:
            if module != "CatalogueProofs":
                subprocess.run([checker, "--fresh", module], cwd=work, env=env, check=True)
        subprocess.run([checker, "--fresh", "CatalogueProofs"], cwd=work, env=env, check=True)
    if proof_sources is not None:
        save_proof_sources(proof_sources, inputs, reports, toolchain)
    print(f"Replayed {len(reports)} Lean theorems with the expected axiom dependencies.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--lean-bin", type=Path, help="directory with pinned lean and leanchecker")
    parser.add_argument("--advisory", help="one advisory with a reviewed source binding")
    parser.add_argument("--proof-sources", type=Path, help="create a new tar of replayed Lean sources")
    args = parser.parse_args()
    if bool(args.advisory) != bool(args.lean_bin) or (args.proof_sources and not args.advisory):
        parser.error("supply --lean-bin and --advisory together to replay a reviewed proof")
    try:
        records = SDK["catalogue"]()
        SDK["verify_index"](records)
        SDK["layouts"](ROOT, records, SDK["candidate_bytes"], SDK["HTTP3"])
        checked = source_proofs(records)
        print(f"{len(checked)} reviewed Lean source bindings for {len(records)} modules.")
        if args.advisory:
            replay(args.lean_bin.resolve(), records, args.advisory, args.proof_sources)
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
