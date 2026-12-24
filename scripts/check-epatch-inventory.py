#!/usr/bin/env python3
"""Check the migration ledger against the pinned Git tree and release receipt fields."""

import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import re
import subprocess
from uuid import UUID

from epatch_inventory_identity import RUNTIME_COLUMNS, RUNTIME_MODE, RUNTIME_PINS, RUNTIME_RECEIPTS


ROOT = Path(__file__).resolve().parents[1]
SOURCE_COMMIT = "62797e6726bdf2deeb73c74a8d9e3abb21c74e27"
SOURCE_TREE = "7d558b91cba7a98488381b0121bbd44cb5d56766"
ADVISORY = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")
SEMVER = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][a-zA-Z0-9-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][a-zA-Z0-9-]*))*)?"
    r"(?:\+[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)?"
)
QUALIFICATION_HASH_FIELDS = (
    "patch_contract_sha256", "runtime_archive_sha256", "artifact_sha256",
    "proof_sha256", "build_inputs_sha256", "abi_sdk_sha256", "epatch_sha256",
    "runtime_activation_receipt_sha256",
)
PUBLICATION_HASH_FIELDS = ("registry_publish_receipt_sha256", "registry_replay_receipt_sha256")
QUALIFICATION_FIELDS = (
    "release_source_commit", "package_name", "package_version", "publisher_namespace",
    "patch_api_version", "sphinx_version", "transport", "sphinx_image_digest",
    *QUALIFICATION_HASH_FIELDS,
)
PUBLICATION_FIELDS = ("registry_version_uuid", *PUBLICATION_HASH_FIELDS)
RELEASE_FIELDS = (*QUALIFICATION_FIELDS, *PUBLICATION_FIELDS)
FIELDS = {
    "advisory", "source_path", "pinned_source_commit", "pinned_source_tree_sha",
    "qualification_status", "qualification_note", *RELEASE_FIELDS,
}
STATUSES = ("pending", "blocked", "qualified", "published")
SOURCE_INPUTS = ("Cargo.toml", "patch.toml", "src/lib.rs")


def source_directories():
    """Read advisory directory identities from Git without fetching their file contents."""
    result = subprocess.run(
        ["git", "--no-replace-objects", "ls-tree", "-z", f"{SOURCE_COMMIT}:cve"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    directories = {}
    for record in filter(None, result.stdout.split("\0")):
        metadata, name = record.split("\t", maxsplit=1)
        _, kind, object_id = metadata.split()
        if kind == "tree" and ADVISORY.fullmatch(name):
            directories[name] = object_id
    if len(directories) != 300:
        raise ValueError(f"expected 300 pinned advisories, found {len(directories)}")
    return directories


def check_source_inputs(directories):
    """Find required inventory input blobs in the pinned tree without reading their contents."""
    result = subprocess.run(
        ["git", "--no-replace-objects", "ls-tree", "-r", "-z", f"{SOURCE_COMMIT}:cve"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    required = {
        f"{advisory}/http-request-filter/{name}": advisory
        for advisory in directories
        for name in SOURCE_INPUTS
    }
    errors = []
    inputs = {advisory: [] for advisory in directories}
    for record in filter(None, result.stdout.split("\0")):
        metadata, path = record.split("\t", maxsplit=1)
        advisory = required.pop(path, None)
        if advisory is None:
            continue
        mode, kind, object_id = metadata.split()
        if kind != "blob" or mode not in {"100644", "100755"}:
            errors.append(f"cve/{path}: pinned source input must be a regular Git blob")
            continue
        inputs[advisory].append({"path": f"cve/{path}", "git_blob": object_id})

    errors.extend(f"cve/{path}: missing pinned source input" for path in sorted(required))
    return errors, inputs


def canonical_uuid(value):
    """Recognize a non-nil UUID in its canonical lowercase spelling."""
    try:
        parsed = UUID(value)
    except ValueError:
        return False
    return parsed.int != 0 and str(parsed) == value


def nonzero_hex(value, length):
    """Require a lowercase immutable identifier and reject its all-zero placeholder."""
    return len(value) == length and re.fullmatch(r"[0-9a-f]+", value) is not None and value != "0" * length


def check_release(row, status):
    """Require signed package and installed evidence, plus Registry readback for published rows."""
    runtime = row.get("release_mode") == RUNTIME_MODE
    hashes = QUALIFICATION_HASH_FIELDS
    receipts = PUBLICATION_HASH_FIELDS
    if runtime:
        proof_only = {"proof_sha256", "build_inputs_sha256", "patch_contract_sha256", *PUBLICATION_HASH_FIELDS}
        if any(row.get(k) for k in proof_only):
            return ["signed Runtime cannot replace proof or replay evidence"]
        if row.get("transport") != "http1":
            return ["signed Runtime requires the isolated HTTP/1 profile"]
        hashes = tuple(k for k in hashes if k not in proof_only) + RUNTIME_PINS
        receipts = RUNTIME_RECEIPTS
        if status == "qualified" and any(row.get(k) for k in ("registry_version_uuid", *receipts)):
            return ["reconcile the complete signed Runtime readback before recording publication"]
    elif any(row.get(k) for k in RUNTIME_COLUMNS):
        return ["unexpected release mode or signed Runtime fields"]
    required = [k for k in QUALIFICATION_FIELDS if k not in QUALIFICATION_HASH_FIELDS] + list(hashes)
    if status == "published":
        required.extend(("registry_version_uuid", *receipts))
    missing = [field for field in required if not row.get(field)]
    if missing:
        return [f"{status} release is missing {', '.join(missing)}"]

    checks = {
        "release_source_commit": nonzero_hex(row["release_source_commit"], 40),
        "package_version": SEMVER.fullmatch(row["package_version"]),
        "patch_api_version": SEMVER.fullmatch(row["patch_api_version"]),
        "sphinx_version": SEMVER.fullmatch(row["sphinx_version"]),
        "publisher_namespace": row["publisher_namespace"].startswith("org/")
        and canonical_uuid(row["publisher_namespace"][4:]),
        "sphinx_image_digest": row["sphinx_image_digest"].startswith("sha256:")
        and nonzero_hex(row["sphinx_image_digest"].removeprefix("sha256:"), 64),
        "transport": row["transport"] in {"http1", "http2", "http3"},
        **{field: nonzero_hex(row[field], 64) for field in hashes},
    }
    if row["registry_version_uuid"]:
        checks["registry_version_uuid"] = canonical_uuid(row["registry_version_uuid"])
    checks.update({
        field: nonzero_hex(row[field], 64)
        for field in receipts if row.get(field)
    })
    errors = [f"invalid {field}" for field, valid in checks.items() if not valid]
    sphinx_version = row["sphinx_version"].partition("+")[0]
    if sphinx_version in {"0.10.0", "0.10.2"} and (
        row["patch_api_version"] != "1.0.0" or row["transport"] != "http1"
    ):
        errors.append(f"Sphinx {sphinx_version} requires Patch API 1.0.0 over HTTP/1.1")
    return errors


def check_inventory(path, directories):
    """Reserve release evidence for qualified rows and keep release identities distinct."""
    errors = []
    statuses = {}
    seen = set()
    release_owners = {}
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle, strict=True)
        header = set(reader.fieldnames or ())
        if header not in (FIELDS, FIELDS.union(RUNTIME_COLUMNS)) or len(reader.fieldnames or ()) != len(header):
            raise ValueError("inventory header differs from the expected schema")
        for row in reader:
            advisory = row["advisory"]
            if None in row or any(value is None or value != value.strip() for value in row.values()):
                errors.append(f"line {reader.line_num}: malformed CSV row or surrounding whitespace")
                continue
            if not ADVISORY.fullmatch(advisory):
                errors.append(f"line {reader.line_num}: invalid advisory identifier")
                continue
            if advisory in seen:
                errors.append(f"{advisory}: duplicate advisory")
            seen.add(advisory)
            if advisory not in directories:
                errors.append(f"{advisory}: advisory not in the pinned Git tree")
            elif (
                row["source_path"] != f"cve/{advisory}"
                or row["pinned_source_commit"] != SOURCE_COMMIT
                or row["pinned_source_tree_sha"] != directories[advisory]
            ):
                errors.append(f"{advisory}: pinned source identity mismatch")

            status = row["qualification_status"]
            statuses[advisory] = status
            if status in {"qualified", "published"}:
                release_errors = check_release(row, status)
                if not release_errors:
                    coordinates = (row["publisher_namespace"], row["package_name"], row["package_version"])
                    identities = [("Registry package version", coordinates)]
                    if row["registry_version_uuid"]:
                        identities.append(("Registry version UUID", row["registry_version_uuid"]))
                    for kind, identity in identities:
                        owner = release_owners.setdefault((kind, identity), advisory)
                        if owner != advisory:
                            release_errors.append(f"{kind} is already recorded for {owner}")
                errors.extend(f"{advisory}: {error}" for error in release_errors)
            elif status in {"pending", "blocked"}:
                populated = [field for field in (*RELEASE_FIELDS, *RUNTIME_COLUMNS) if row.get(field)]
                if populated:
                    errors.append(f"{advisory}: {status} row has release evidence in {', '.join(populated)}")
                if status == "blocked" and not row["qualification_note"]:
                    errors.append(f"{advisory}: blocked row needs a qualification note")
            else:
                errors.append(f"{advisory}: unknown qualification status {status!r}")

    errors.extend(f"{advisory}: missing from the inventory" for advisory in sorted(directories.keys() - seen))
    return errors, statuses


def main():
    """Validate the ledger and its inputs, then print counts or the pinned input manifest."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=ROOT / "docs/epatch-migration.csv")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--source-commit", action="store_true", help="Print the pinned source commit")
    output.add_argument("--source-manifest", action="store_true", help="Print the pinned pinned source inputs as JSON")
    args = parser.parse_args()
    if args.source_commit:
        print(SOURCE_COMMIT)
        return 0

    try:
        target_tree = subprocess.check_output(
            ["git", "--no-replace-objects", "rev-parse", "--verify", f"{SOURCE_COMMIT}^{{tree}}"],
            cwd=ROOT, text=True,
        ).strip()
        if target_tree != SOURCE_TREE:
            raise ValueError("pinned catalogue root tree mismatch")
        directories = source_directories()
        errors, statuses = check_inventory(args.inventory, directories)
        input_errors, inputs = check_source_inputs(directories)
    except (OSError, ValueError, csv.Error, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
    if errors or input_errors:
        parser.exit(1, "\n".join(errors + input_errors) + "\n")
    if args.source_manifest:
        print(json.dumps({
            "source_commit": SOURCE_COMMIT,
            "source_tree": SOURCE_TREE,
            "advisories": [
                {
                    "advisory": advisory,
                    "qualification_status": statuses[advisory],
                    "source_tree": directories[advisory],
                    "pinned_source_inputs": sorted(inputs[advisory], key=lambda entry: entry["path"]),
                }
                for advisory in sorted(directories)
            ],
        }, indent=2))
    else:
        counts = Counter(statuses.values())
        print(", ".join(f"{counts[status]} {status}" for status in STATUSES))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
