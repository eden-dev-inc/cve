#!/usr/bin/env python3
"""Check source bindings and replay the catalogue's Lean readiness proofs."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
SHARED = "EdenRequestReadiness"
IMPORT = f"prelude\nimport {SHARED}\n"
ENTRYPOINT = re.compile(
    r"(?m)^impl RemediationModule<Request<'_>> for (?P<guard>\w+) \{\s*"
    r"(?:///[^\n]*\n\s*)*"
    r"fn evaluate\(&self, request: &Request<'_>, edits: &mut Edits<'_>\)"
    r" -> Result<Decision, Failure> \{"
)
HEADER_GATE = re.compile(
    r"\s*(?:let _ = edits;\s*)?"
    r"let (?P<count>_|header_count) = match request\.header_count\(\) \{\s*"
    r"Availability::Ready\(count\) => count,\s*"
    r"Availability::NeedMore => return Ok\(Decision::NeedMore\),\s*"
    r"Availability::Unavailable => return Err\(Failure\),\s*"
    r"\};\s*"
)
COMPLETE_GATE = re.compile(
    r"let message = request\.message\(\);\s*"
    r"if !message\.is_complete\(\) \{\s*return Ok\(Decision::NeedMore\);\s*\}"
)
TOMCAT = "CVE-2025-24813"
TOMCAT_SOURCE = "c5947c2778a896597117da3dfba39af8e83a1d9557d976d8da8115e6735cea2d"
TOMCAT_THEOREMS = ("refusalExact", "continuationExact", "incompleteWaits", "neverEdits")


def project(source):
    """Recognize the readiness prefix at the SDK's actual evaluator entrypoint."""
    (entrypoint,) = ENTRYPOINT.finditer(source)
    if f"unsafe {{ http::invoke(&{entrypoint['guard']}, input, sink, output) }}" not in source:
        raise ValueError("SDK wrapper does not invoke the recognized guard")
    gate = HEADER_GATE.match(source, entrypoint.end())
    if gate is None:
        raise ValueError("unsupported header readiness check")
    end = gate.end()
    if gate["count"] == "header_count":
        ignored = re.compile(r"let _ = header_count;\s*").match(source, end)
        if ignored is not None:
            end = ignored.end()
    return COMPLETE_GATE.match(source, end) is not None


def check_tomcat_port(adapter, legacy):
    """Require the Proof V1 port to preserve the reviewed evaluator byte for byte."""
    for before, after in (
        (b"Decision, EDIT, EditSink", b"Decision, EditSink"),
        (b"CONTINUE | REFUSE | NEED_MORE | EDIT", b"CONTINUE | REFUSE | NEED_MORE"),
        (b"fn eden_http_remediation_v3()", b"fn eden_http_proof_remediation_v1()"),
    ):
        if legacy.count(before) != 1:
            raise ValueError("Tomcat ABI declaration differs from the reviewed source")
        legacy = legacy.replace(before, after, 1)

    port = (adapter / "epatch/proof/tomcat_guard_v1.rs").read_bytes()
    if port != legacy:
        raise ValueError("Tomcat Proof V1 source differs from the reviewed ABI port")


def source_proofs(write):
    """Bind each theorem's source identity and gate to its inventoried Rust blob."""
    inventory = json.loads(subprocess.check_output(
        [sys.executable, str(ROOT / "scripts/check-epatch-inventory.py"), "--source-manifest"],
        cwd=ROOT,
    ))
    proofs = []
    counts = Counter()
    for row in inventory["advisories"]:
        advisory = row["advisory"]
        (source_pin,) = (
            item for item in row["legacy_source_inputs"] if item["path"].endswith("/src/lib.rs")
        )
        source = ROOT / source_pin["path"]
        try:
            original = subprocess.check_output(
                ["git", "--no-replace-objects", "cat-file", "blob", source_pin["git_blob"]],
                cwd=ROOT,
            )
            if source.read_bytes() != original:
                raise ValueError("Rust source differs from the inventoried blob")
            digest = sha256(original).hexdigest()
            complete = project(original.decode("utf-8"))
            if advisory == TOMCAT:
                if digest != TOMCAT_SOURCE:
                    raise ValueError("Tomcat decision model needs review for the changed source")
                check_tomcat_port(source.parent.parent, original)
            namespace = advisory.replace("-", "_")
            body = (
                f"namespace {namespace}\n\n"
                f'/-- Pinned evaluator {advisory} and its observed readiness checks. -/\n'
                f'def source : {SHARED}.Source := ⟨"{digest}", {str(complete).lower()}⟩\n\n'
                f'/-- Readiness contract for this patch\'s evaluator. -/\n'
                f"theorem requestReadiness : {SHARED}.ReadinessHolds source :=\n"
                f"  {SHARED}.readiness source\n\n"
                f"end {namespace}\n"
            )
            proof = source.parent.parent / "proof/RequestReadiness.lean"
            if write:
                proof.parent.mkdir(exist_ok=True)
                proof.write_text(IMPORT + "\n" + body, encoding="utf-8")
            elif proof.read_text(encoding="utf-8") != IMPORT + "\n" + body:
                raise ValueError("Lean proof differs from its source binding")
            proofs.append((body, f"{namespace}.requestReadiness"))
            counts[complete] += 1
        except (ValueError, OSError) as error:
            raise ValueError(f"{advisory}: {error}") from error
    return proofs, counts


def replay(lean_bin, proofs):
    """Compile the checked proofs together and replay all declarations in a fresh kernel."""
    lean = lean_bin / "lean"
    checker = lean_bin / "leanchecker"
    version = (ROOT / "proof/lean-toolchain").read_text().strip().split(":v")[1]
    actual_version = subprocess.check_output([lean, "--version"], text=True)
    if not actual_version.startswith(f"Lean (version {version},"):
        raise ValueError(f"expected Lean {version}")
    tomcat = ROOT / "cve" / TOMCAT / "http-request-filter/proof/TomcatGuard.lean"
    tomcat_source = tomcat.read_text(encoding="utf-8")
    if not tomcat_source.startswith(IMPORT):
        raise ValueError("Tomcat proof must import the shared readiness model")

    theorems = [name for _, name in proofs]
    theorems.extend(f"EdenTomcatGuard.{name}" for name in TOMCAT_THEOREMS)
    audit = "".join(f"#print axioms {name}\n" for name in theorems)
    with TemporaryDirectory(prefix="eden-catalogue-lean-") as directory:
        work = Path(directory)
        (work / f"{SHARED}.lean").write_bytes((ROOT / "proof" / f"{SHARED}.lean").read_bytes())
        (work / "CatalogueProofs.lean").write_text(
            IMPORT + "\n" + tomcat_source[len(IMPORT):] + "\n" +
            "\n".join(body for body, _ in proofs) + "\n" + audit,
            encoding="utf-8",
        )
        env = dict(os.environ, LEAN_PATH=directory,
                   PATH=os.pathsep.join((str(lean_bin), os.defpath)))
        subprocess.run(
            [lean, "-DwarningAsError=true", "-o", f"{SHARED}.olean", f"{SHARED}.lean"],
            cwd=work, env=env, check=True,
        )
        result = subprocess.run(
            [lean, "-DwarningAsError=true", "-o", "CatalogueProofs.olean", "CatalogueProofs.lean"],
            cwd=work, env=env, text=True, stdout=subprocess.PIPE,
        )
        if result.returncode:
            raise ValueError("\n".join(line for line in result.stdout.splitlines()
                                       if line and not line.startswith("'")))
        expected = {f"'{name}' does not depend on any axioms" for name in theorems}
        observed = set(result.stdout.splitlines())
        if observed != expected:
            differences = "\n".join(sorted(observed - expected or expected - observed))
            raise ValueError(f"proof axiom audit differs from expectations:\n{differences}")
        subprocess.run([checker, "--fresh", SHARED], cwd=work, env=env, check=True)
        subprocess.run([checker, "--fresh", "CatalogueProofs"], cwd=work, env=env, check=True)
    print(f"Replayed {len(theorems)} axiom-free Lean theorems.")


def main():
    """Check all pinned advisories and optionally invoke the pinned Lean tools."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the individual proofs")
    parser.add_argument("--lean-bin", type=Path, help="directory with pinned lean and leanchecker")
    args = parser.parse_args()
    try:
        proofs, counts = source_proofs(args.write)
        print(f"Checked {len(proofs)} source bindings ({counts[True]} with immediate completeness checks).")
        if args.lean_bin is not None:
            replay(args.lean_bin.resolve(), proofs)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
