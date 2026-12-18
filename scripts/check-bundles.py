#!/usr/bin/env python3
"""Check public CVE bundle metadata and published T3 reproduction results (Python 3.11+)."""

import argparse
import base64
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parent.parent
CVE = r"(?:CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})"
SHARED_FILES = {
    ".github/workflows/bundle-check.yml",
    "cve/README.md",
    "cve/patch-titles.json",
    "docs/case-studies/README.md",
    "scripts/check-bundles.py",
}
REQUIRED_FILES = ("api.md", "Cargo.toml", "patch.toml", "deployment.json", "src/lib.rs")
REQUIRED_EVIDENCE_FILES = (
    "README.md",
    "reproduction-pack.json",
    "pack-signature.json",
    "reproduction-pack.sig",
    "public-key.spki.der",
    "artifact-pin.json",
    "boundary-corpus.jsonl",
    "decision-vectors.json",
    "pre-patch-capture.json",
    "post-patch-capture.json",
    "admission-receipt.json",
    "module-decision-receipt.json",
    "runs.json",
    "bindings.json",
)
ML_DSA_65_SIGNATURE_BYTES = 3309


def changed_cves(base):
    output = subprocess.check_output(
        ["git", "diff", "--name-status", "--no-renames", "-z", base, "HEAD", "--"],
        cwd=ROOT,
    )
    fields = output.decode().split("\0")
    paths = []
    added = set()
    index = 0
    while index + 1 < len(fields):
        status, path = fields[index], fields[index + 1]
        index += 2
        if not path:
            continue
        paths.append(path)
        if status.startswith("A"):
            bundle = re.fullmatch(rf"cve/({CVE})/README\.md", path)
            if bundle:
                added.add(bundle[1])
    if SHARED_FILES.intersection(paths):
        return None, added

    cves = set()
    for path in paths:
        bundle = re.match(rf"cve/({CVE})/", path)
        study = re.fullmatch(rf"docs/case-studies/({CVE.replace('-', '_')})\.md", path)
        if bundle:
            cves.add(bundle[1])
        if study:
            cves.add(study[1].replace("_", "-"))
    return cves, added


def check_deployment(deployment):
    """A native callback cannot be loaded by an HTTP structure rule."""
    tier = deployment.get("tier1")
    if tier is None:
        if (deployment.get("status") != "native_inputs_only" or "tier1" in deployment
                or "tier2" in deployment):
            yield "missing example policy or explicit native_inputs_only status"
        return
    if "status" in deployment:
        yield "a native input record cannot also specify a deployment"
    if tier["profile"] == "http-structure-v1":
        rules = tier["policy"]["rules"]
        if not isinstance(rules, list) or not rules:
            yield "expected HTTP structure rules"
            return
        for rule in rules:
            if rule["require"]["kind"] not in {"deny", "header_absent", "json_members_absent", "media_type"}:
                yield "unsupported HTTP structure requirement"
    elif tier["profile"] != "http-header-presence-v1":
        yield "unknown example HTTP policy"


def check_adapter(adapter, cve, reservations):
    for name in REQUIRED_FILES:
        if not (adapter / name).is_file():
            yield f"missing {name}"

    try:
        cargo = tomllib.loads((adapter / "Cargo.toml").read_text())
        patch = tomllib.loads((adapter / "patch.toml").read_text())["patch"]
        deployment = json.loads((adapter / "deployment.json").read_text())
        yield from check_deployment(deployment)
        module, title, version = patch["module"], patch["title"], patch["semver"]
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
        if not slug or module != slug:
            yield "patch.module must be the lowercase hyphenated patch.title"
        if reservations.get(module) != cve:
            yield f"{module!r} must be reserved for {cve} in cve/patch-titles.json"
        if cargo["package"]["name"] != module or deployment["module"] != module:
            yield "Cargo package and deployment module must match patch.module"
        if cargo["lib"]["name"] != slug.replace("-", "_"):
            yield "Rust library target must use the patch slug with underscores"
        if cargo["package"]["version"] != version or deployment["semver"] != version:
            yield "Cargo and deployment versions must match patch.semver"
        if patch["advisory"] != cve or deployment["advisory"] != cve:
            yield "patch and deployment advisory must match the CVE folder"
    except FileNotFoundError:
        return  # Missing files were already reported above.
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        yield f"invalid bundle metadata: {error}"


def bound_file(evidence, name, files):
    """Return a file's declared binding after confirming the listed bytes exist."""
    if name not in files:
        return None
    path = evidence / name
    if not path.is_file():
        return None
    data = path.read_bytes()
    expected = files[name]
    if sha256(data).hexdigest() != expected.get("sha256") or len(data) != expected.get("size_bytes"):
        return None
    return expected


def check_proofs(adapter, cve):
    """Validate source-bound Lean proof presence when the adapter publishes proofs."""
    proof = adapter / "proof"
    if not proof.is_dir():
        return
    readiness = proof / "RequestReadiness.lean"
    decisions = sorted(path for path in proof.glob("*.lean") if path.name != "RequestReadiness.lean")
    if not readiness.is_file():
        yield "proof/RequestReadiness.lean is missing"
    if not decisions:
        yield "proof/ is missing a decision proof (.lean)"
    for path in proof.glob("*.lean"):
        if not path.read_text(encoding="utf-8").startswith("prelude\n"):
            yield f"proof/{path.name} must use the prelude"
    if readiness.is_file():
        source_path = adapter / "src/lib.rs"
        if source_path.is_file():
            digest = sha256(source_path.read_bytes()).hexdigest()
            text = readiness.read_text(encoding="utf-8")
            if f'"{digest}"' not in text:
                yield "proof/RequestReadiness.lean must bind the src/lib.rs sha256"
            if "theorem requestReadiness" not in text:
                yield "proof/RequestReadiness.lean must declare requestReadiness"


def check_evidence(evidence, cve):
    """Validate one adapter's published T3 reproduction results."""
    for name in REQUIRED_EVIDENCE_FILES:
        if not (evidence / name).is_file():
            yield f"missing evidence/{name}"
    observation_paths = sorted((evidence / "observations").glob("*.json")) if (evidence / "observations").is_dir() else []
    if not observation_paths:
        yield "missing evidence/observations/*.json"
    try:
        pack_raw = (evidence / "reproduction-pack.json").read_bytes()
        pack = json.loads(pack_raw)
        canonical = json.dumps(pack, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
        if canonical != pack_raw:
            yield "evidence/reproduction-pack.json must be canonical JSON"
        if pack.get("type") != "eden.remediation.pack.v1":
            yield "evidence/reproduction-pack.json has an unsupported type"

        signature = json.loads((evidence / "pack-signature.json").read_text())
        key_bytes = (evidence / "public-key.spki.der").read_bytes()
        fingerprint = "sha256:" + sha256(key_bytes).hexdigest()
        if signature.get("algorithm") != "ML_DSA_65":
            yield "evidence/pack-signature.json must declare ML_DSA_65"
        if signature.get("key_id") != fingerprint:
            yield "evidence/pack-signature.json key_id must match public-key.spki.der"
        try:
            sig_bytes = base64.b64decode(signature.get("signature", ""), validate=True)
        except (ValueError, TypeError):
            yield "evidence/pack-signature.json signature is not valid base64"
            sig_bytes = b""
        if sig_bytes and len(sig_bytes) != ML_DSA_65_SIGNATURE_BYTES:
            yield "evidence/pack-signature.json ML-DSA-65 signature must be 3309 bytes"
        if sig_bytes != (evidence / "reproduction-pack.sig").read_bytes():
            yield "evidence/reproduction-pack.sig must match pack-signature.json"

        artifact_pin = json.loads((evidence / "artifact-pin.json").read_text())
        vulnerable = artifact_pin.get("vulnerable", {})
        affected = pack.get("affected_artifact", {})
        if vulnerable.get("sha256") != affected.get("sha256") or vulnerable.get("size_bytes") != affected.get("size_bytes"):
            yield "evidence/artifact-pin.json vulnerable artifact differs from pack affected_artifact"

        bindings = json.loads((evidence / "bindings.json").read_text())
        files = bindings.get("files", {})
        if not isinstance(files, dict):
            yield "evidence/bindings.json files must be an object"
            files = {}
        for name, expected in files.items():
            path = evidence / name
            if not path.is_file():
                yield f"evidence/bindings.json names missing file {name}"
                continue
            data = path.read_bytes()
            if sha256(data).hexdigest() != expected.get("sha256") or len(data) != expected.get("size_bytes"):
                yield f"evidence/{name} digest differs from bindings.json"

        def nested(document, *keys):
            value = document
            for key in keys:
                if not isinstance(value, dict):
                    return None
                value = value.get(key)
            return value

        comparisons = (
            ("boundary-corpus.jsonl", nested(pack, "boundary_input")),
            ("decision-vectors.json", nested(pack, "boundary_input", "decision_vectors")),
            ("pre-patch-capture.json", nested(pack, "pre_patch_capture", "capture")),
            ("post-patch-capture.json", nested(pack, "post_patch_capture", "capture")),
            ("admission-receipt.json", nested(pack, "post_patch_capture", "admission_receipt")),
            ("module-decision-receipt.json", nested(pack, "post_patch_capture", "module_decision_receipt")),
        )
        pack_bindings = bindings.get("pack_bindings", {})
        expected_pairs = {
            "boundary_input": "boundary-corpus.jsonl",
            "boundary_input.decision_vectors": "decision-vectors.json",
            "pre_patch_capture.capture": "pre-patch-capture.json",
            "post_patch_capture.capture": "post-patch-capture.json",
            "post_patch_capture.admission_receipt": "admission-receipt.json",
            "post_patch_capture.module_decision_receipt": "module-decision-receipt.json",
        }
        if pack_bindings != expected_pairs:
            yield "evidence/bindings.json pack_bindings must map the published pack fields"
        for name, bound_file_binding in comparisons:
            declared = bound_file(evidence, name, files)
            if declared is None:
                yield f"evidence/{name} is not validly bound in bindings.json"
            elif not isinstance(bound_file_binding, dict) or bound_file_binding.get("sha256") != declared.get("sha256") or bound_file_binding.get("size_bytes") != declared.get("size_bytes"):
                yield f"evidence/reproduction-pack.json binding differs from bindings.json for {name}"

        admission = json.loads((evidence / "admission-receipt.json").read_text())
        module_bundle = pack.get("module_bundle", {})
        if (admission.get("module_elf_sha256") != module_bundle.get("sha256")
                or admission.get("module_elf_size_bytes") != module_bundle.get("size_bytes")):
            yield "evidence/admission-receipt.json module identity differs from pack module_bundle"

        counts = pack.get("evidence_counts", {})
        if (evidence / "boundary-corpus.jsonl").is_file():
            corpus = [line for line in (evidence / "boundary-corpus.jsonl").read_text().splitlines() if line.strip()]
            if len(corpus) != counts.get("corpus_size"):
                yield "evidence/boundary-corpus.jsonl line count differs from pack corpus_size"
        if (evidence / "decision-vectors.json").is_file():
            vectors = json.loads((evidence / "decision-vectors.json").read_text()).get("vectors", [])
            if len(vectors) != counts.get("decision_vector_coverage_count"):
                yield "evidence/decision-vectors.json count differs from pack decision_vector_coverage_count"
            if sum(1 for vector in vectors if vector.get("negative_control")) != counts.get("negative_control_count"):
                yield "evidence/decision-vectors.json negative control count differs from pack negative_control_count"

        runs_doc = json.loads((evidence / "runs.json").read_text())
        run_entries = runs_doc.get("observations_files", [])
        if len(run_entries) != counts.get("reproduction_run_count"):
            yield "evidence/runs.json entry count differs from pack reproduction_run_count"
        if len({entry.get("run_id") for entry in run_entries}) != len(run_entries):
            yield "evidence/runs.json run_id values must be unique"
        listed = set()
        for entry in run_entries:
            relative = entry.get("observations_file", "")
            path = evidence / relative
            if not path.is_file():
                yield f"evidence/runs.json names missing observation file {relative}"
                continue
            listed.add(path.resolve())
            if sha256(path.read_bytes()).hexdigest() != entry.get("observations_sha256"):
                yield f"evidence/runs.json observations_sha256 differs for {relative}"
        if {path.resolve() for path in observation_paths} - listed:
            yield "evidence/observations contains files not listed in runs.json"
        if run_entries:
            first = json.loads((evidence / run_entries[0]["observations_file"]).read_text())
            image = (first.get("environment", {}).get("verification_image_sha256") or "").removeprefix("sha256:")
            if image != pack.get("sphinx_image_sha256"):
                yield "evidence observations image digest differs from pack sphinx_image_sha256"
        for capture_name in ("pre-patch-capture.json", "post-patch-capture.json"):
            if (evidence / capture_name).is_file():
                capture = json.loads((evidence / capture_name).read_text())
                if len(capture.get("runs", [])) != len(run_entries):
                    yield f"evidence/{capture_name} run count differs from runs.json"
                if capture.get("advisory") != cve:
                    yield f"evidence/{capture_name} advisory differs from the bundle"
    except (OSError, ValueError, KeyError, TypeError) as error:
        yield f"invalid evidence set: {error}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cve", metavar="ADVISORY-ID", nargs="*")
    parser.add_argument("--base", help="Check bundles changed between this Git ref and HEAD")
    args = parser.parse_args()
    if args.base and args.cve:
        parser.error("pass CVE IDs or --base")
    for cve in args.cve:
        if not re.fullmatch(CVE, cve):
            parser.error(f"invalid CVE ID: {cve}")

    changed, added = changed_cves(args.base) if args.base else (None, set())
    count, errors = check_bundles(added, changed=changed, selected=args.cve)
    if errors:
        parser.exit(1, "\n".join(errors) + "\n")
    print(f"Checked {count} CVE bundle(s)." if count else "No CVE bundles selected.")
    return 0


def check_bundles(added, *, changed=None, selected=None):
    """Apply the same evidence rules to all bundles or a requested subset."""
    bundle_root = ROOT / "cve"
    studies = ROOT / "docs/case-studies"
    bundles = {
        path.name: path for path in bundle_root.iterdir()
        if re.fullmatch(CVE, path.name) and path.is_dir()
    }
    bundle_index = (bundle_root / "README.md").read_text()
    indexed_cves = set(re.findall(rf"\]\(({CVE})/README\.md\)", bundle_index))
    known_cves = bundles.keys() | indexed_cves
    targets = set(selected) if selected else known_cves
    if changed is not None:
        targets = targets & changed
    if not targets:
        return 0, []

    reservations = json.loads((bundle_root / "patch-titles.json").read_text())
    study_index = (studies / "README.md").read_text()
    errors = []
    for cve in sorted(targets):
        if cve not in bundles:
            errors.append(f"{cve}: no bundle in cve/")
            continue
        folder = bundles[cve]
        study = cve.replace("-", "_") + ".md"
        if not (folder / "README.md").is_file():
            errors.append(f"{cve}: missing README.md")
        if cve not in indexed_cves:
            errors.append(f"{cve}: missing link in cve/README.md")
        if not (studies / study).is_file() or f"]({study})" not in study_index:
            errors.append(f"{cve}: missing case study or link in docs/case-studies/README.md")

        adapters = sorted(
            adapter for adapter in folder.iterdir()
            if adapter.is_dir() and adapter.name.endswith("-filter")
        )
        if not adapters:
            errors.append(f"{cve}: no adapter bundle")
        evidence_dirs = []
        proof_dirs = []
        for adapter in adapters:
            errors.extend(
                f"{adapter.relative_to(ROOT)}: {error}"
                for error in check_adapter(adapter, cve, reservations)
            )
            errors.extend(
                f"{adapter.relative_to(ROOT)}: {error}"
                for error in check_proofs(adapter, cve)
            )
            evidence = adapter / "evidence"
            if evidence.is_dir():
                evidence_dirs.append(evidence)
            if (adapter / "proof").is_dir():
                proof_dirs.append(adapter / "proof")
        if not evidence_dirs:
            if cve in added:
                errors.append(
                    f"{cve}: missing T3 reproduction evidence directory "
                    "(adapter/evidence/reproduction-pack.json and companions)"
                )
        if not proof_dirs:
            if cve in added:
                errors.append(
                    f"{cve}: missing Lean proof sources "
                    "(adapter/proof/RequestReadiness.lean and a decision proof)"
                )
        for evidence in evidence_dirs:
            errors.extend(
                f"{evidence.relative_to(ROOT)}: {error}"
                for error in check_evidence(evidence, cve)
            )

    return len(targets), errors


if __name__ == "__main__":
    raise SystemExit(main())
