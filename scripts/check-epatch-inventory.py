#!/usr/bin/env python3
"""Check the migration ledger against the pinned Git tree and release receipt fields."""

import argparse
from collections import Counter
import csv
from pathlib import Path
import re
import subprocess
from uuid import UUID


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
HASH_FIELDS = (
    "patch_contract_sha256", "runtime_archive_sha256", "artifact_sha256",
    "proof_sha256", "build_inputs_sha256", "abi_sdk_sha256", "epatch_sha256",
    "runtime_activation_receipt_sha256", "registry_publish_receipt_sha256",
    "registry_replay_receipt_sha256",
)
RELEASE_FIELDS = (
    "release_source_commit", "package_name", "package_version", "publisher_namespace",
    "registry_version_uuid", "patch_api_version", "sphinx_version", "transport",
    "sphinx_image_digest", *HASH_FIELDS,
)
FIELDS = {
    "advisory", "source_path", "pinned_source_commit", "pinned_source_tree_sha",
    "qualification_status", "qualification_note", *RELEASE_FIELDS,
}
STATUSES = ("pending", "blocked", "published")


def source_directories():
    """Read advisory directory identities from Git without fetching their file contents."""
    result = subprocess.run(
        ["git", "ls-tree", "-z", f"{SOURCE_COMMIT}:cve"],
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


def canonical_uuid(value):
    """Recognize a non-nil UUID in its canonical lowercase spelling."""
    try:
        parsed = UUID(value)
    except ValueError:
        return False
    return parsed.int != 0 and str(parsed) == value


def check_published(row):
    """Validate the identities required after release admission and Registry readback."""
    missing = [field for field in RELEASE_FIELDS if not row[field]]
    if missing:
        return [f"published release is missing {', '.join(missing)}"]

    checks = {
        "release_source_commit": re.fullmatch(r"[0-9a-f]{40}", row["release_source_commit"]),
        "package_version": SEMVER.fullmatch(row["package_version"]),
        "patch_api_version": SEMVER.fullmatch(row["patch_api_version"]),
        "sphinx_version": SEMVER.fullmatch(row["sphinx_version"]),
        "publisher_namespace": row["publisher_namespace"].startswith("org/")
        and canonical_uuid(row["publisher_namespace"][4:]),
        "registry_version_uuid": canonical_uuid(row["registry_version_uuid"]),
        "sphinx_image_digest": re.fullmatch(r"sha256:[0-9a-f]{64}", row["sphinx_image_digest"]),
        "transport": row["transport"] in {"http1", "http2", "http3"},
        **{field: re.fullmatch(r"[0-9a-f]{64}", row[field]) for field in HASH_FIELDS},
    }
    errors = [f"invalid {field}" for field, valid in checks.items() if not valid]
    if row["sphinx_version"].partition("+")[0] == "0.10.0" and (
        row["patch_api_version"] != "1.0.0" or row["transport"] != "http1"
    ):
        errors.append("Sphinx 0.10.0 requires Patch API 1.0.0 over HTTP/1.1")
    return errors


def check_inventory(path, directories):
    """Report omitted, duplicate, malformed and incorrectly promoted ledger rows."""
    errors = []
    statuses = Counter()
    seen = set()
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle, strict=True)
        if set(reader.fieldnames or ()) != FIELDS or len(reader.fieldnames or ()) != len(FIELDS):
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
            statuses[status] += 1
            if status == "published":
                errors.extend(f"{advisory}: {error}" for error in check_published(row))
            elif status == "blocked" and not row["qualification_note"]:
                errors.append(f"{advisory}: blocked row needs a qualification note")
            elif status not in STATUSES:
                errors.append(f"{advisory}: unknown qualification status {status!r}")

    errors.extend(f"{advisory}: missing from the inventory" for advisory in sorted(directories.keys() - seen))
    return errors, statuses


def main():
    """Check the ledger, exit nonzero for errors, and print counts by state."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=ROOT / "docs/epatch-migration.csv")
    parser.add_argument("--source-commit", action="store_true", help="Print the pinned source commit")
    args = parser.parse_args()
    if args.source_commit:
        print(SOURCE_COMMIT)
        return 0

    try:
        target_tree = subprocess.check_output(
            ["git", "rev-parse", "--verify", f"{SOURCE_COMMIT}^{{tree}}"], cwd=ROOT, text=True,
        ).strip()
        if target_tree != SOURCE_TREE:
            raise ValueError("pinned catalogue root tree mismatch")
        errors, statuses = check_inventory(args.inventory, source_directories())
    except (OSError, ValueError, csv.Error, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
    if errors:
        parser.exit(1, "\n".join(errors) + "\n")
    print(", ".join(f"{statuses[status]} {status}" for status in STATUSES))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
