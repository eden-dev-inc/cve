#!/usr/bin/env python3
"""Check the migration ledger against the pinned Git tree and release receipt fields."""

import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from uuid import UUID

from catalogue_layouts import GUARD_HOLDS, current_source, project_name
from catalogue_sdk import SDK_ARCHIVE, SDK_MANIFEST
from epatch_inventory_identity import (
    MIGRATION, RUNTIME_COLUMNS, RUNTIME_MODE, RUNTIME_PINS, RUNTIME_RECEIPTS,
    SOURCE_PINS, SUPPLEMENT, inventory_row_sha256,
)


ROOT = Path(__file__).resolve().parents[1]
SOURCE_COMMIT = "62797e6726bdf2deeb73c74a8d9e3abb21c74e27"
SOURCE_TREE = "7d558b91cba7a98488381b0121bbd44cb5d56766"
SUPPLEMENT_COMMIT = "1ca70d58d310d7481c0fa3e77b83885fd1e972a3"
SUPPLEMENT_TREE = "abe17b5da6505d4b43d626a83f88b1ab7c324d50"
# Assign each addition to the first reviewed snapshot that includes it.
SUPPLEMENT_SNAPSHOTS = (
    (SUPPLEMENT_COMMIT, SUPPLEMENT_TREE),
    ("a09c068d971dbbf1557d2921401807f8d20472f0", "e10abe8b6f5dc12ebe3ecd3fc186228e944d4e18"),
    ("8dc3764ec1f1f7110ada67a1d0b3c19b936aa2bd", "8bbdc465d71adc71ca26f3759fbe978be4a1dd61"),
    ("511fc1ae26fa881b806834aea808ff172b78cfce", "2f2d49902b0d6d1f421068e4c704fd1452ad4777"),
    ("221de03c6601187fb4cd70d7bc78eccaf63ec462", "e470b348651b7836d972e0126eca8ed49d4f8d0c"),
    ("75840d3f8e50bfd9ac8c2ee247447cd4cf9e55ed", "7c840a2defff9897e9a8f9fe05129be6759823d9"),
    ("dd9204ebcc919fe92f550e668ed5a9b3b0082b41", "a2183fbd0fcc1dc02d6eb3c88ef26c42987c0e5a"),
    ("92a4171bdd04ef39f922aa9e390413d4d5700195", "667bccbdbe94c7718fe4884a30b028e34d0ef7ce"),
    ("ccb0df43f58c8773aaed3d088e1d3b41882bee86", "7f781e7650a6e3d31ef3d9140ff71fa10f29b302"),
    ("4ce80e8d9c09b240912c80795e1fccc747dd6623", "0d8789845e4aee6e45e1809d29eaeb531ed1784a"),
    ("15912bae4834716bcb93f1024edcb9f2ea907876", "ebbcb604d84e4372d73902bc8e6a682eeeda4520"),
    ("0f4614a83f60c27751ee3fac2eb0a34567819307", "92c6459abb3607124ad370a1ad428646d1ad594f"),
    ("6d76311a9f66971f77e6f6f8826588c91985a6ba", "eddb6602e7b6a1996ff9e2b119f595a06405bfdc"),
    ("ddcbc055e316acd2c40790b62b8e37aa97c4e6b7", "042f1ad0104e4ac4ea2184a37681e5bd91b67281"),
    ("0f326d341d63d8b52c8a0f6f9d5cdd3b8ed8b9e7", "96189a52a1375586b3ec94541d0c17f60591f718"),
    ("1833ed5dfc94ec9c92479ed6f410207c66d1a4fa", "ddcc962d713954b715edd6f4133c776b51a0dab7"),
    ("dda2ee38d225b7f1dca8595e99b8d3d6582294d4", "5b133ba6e24f3df0f22318cd5455b04e1f97b9c1"),
    ("28283447854e70dc91b37c443c2cc0b254a392b1", "8404268c3b9755d1919232961878eeafbb523602"),
    ("588614d1ec876accec161e6b4e0b3d17145a5f2c", "a6600eee8e7be57d8e96c064030ddd53b5c9ddd0"),
    ("619238b34f5dcadf1a678a94d97993e85ce04d43", "fe9ba804e17666e71d8104d6f05ac202a252a935"),
)
# Preserve the original intake and ledger hashes. Each reviewed update pins
# the entire project tree and the exact files that differ from intake.
REVIEWED_PROJECTS = {
    "CVE-2026-114605": ("1c183b03b61cf880df571387eed1b1109d044aa8", ("epatch.example.toml",)),
    "CVE-2026-142748": ("2ddbf05d28a4465787464024635866512351c71e", ("epatch.example.toml",)),
    "CVE-2026-48710": ("8c4d7a43fd48ff1d5905442e08f8ebd832859a8f", ("README.md", "vectors.json")),
    "CVE-2026-53539": ("e6382f5289ac714e18fc86d2e60f03bb632b43da", ("epatch.example.toml",)),
}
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


def git(*args):
    """Only consult objects already present in the checkout."""
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args], cwd=ROOT, text=True,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "", "GIT_OPTIONAL_LOCKS": "0"},
    )


def source_directories(commit, tree):
    """Read advisory directory identities from Git without fetching their file contents."""
    if git("rev-parse", "--verify", f"{commit}^{{tree}}").strip() != tree:
        raise ValueError("pinned catalogue root tree mismatch")
    result = git("ls-tree", "-z", f"{commit}:cve")
    directories = {}
    for record in filter(None, result.split("\0")):
        metadata, name = record.split("\t", maxsplit=1)
        _, kind, object_id = metadata.split()
        if kind == "tree" and ADVISORY.fullmatch(name):
            directories[name] = object_id
    return directories


def supplemental_sources(original):
    """Bind additions to reviewed commits independently of the submitted CSV."""
    seen = set(original)
    pins = {}
    for commit, tree in SUPPLEMENT_SNAPSHOTS:
        directories = source_directories(commit, tree)
        if not seen <= directories.keys():
            raise ValueError("reviewed advisory missing from later catalogue")
        for advisory in directories.keys() - seen:
            pins[advisory] = (commit, directories[advisory])
        seen.update(directories)
    return pins


def check_source_inputs(directories):
    """Find required inventory input blobs in the pinned tree without reading their contents."""
    result = git("ls-tree", "-r", "-z", f"{SOURCE_COMMIT}:cve")
    required = {
        f"{advisory}/http-request-filter/{name}": advisory
        for advisory in directories
        for name in SOURCE_INPUTS
    }
    errors = []
    inputs = {advisory: [] for advisory in directories}
    for record in filter(None, result.split("\0")):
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


def reviewed_inputs_match(paths, revision=None, *, base=None):
    """Compare the worktree or a release commit with the reviewed input tree."""
    if revision is None and git("ls-files", "--others", "--exclude-per-directory=.gitignore",
                                "-z", "--", *paths):
        return False
    refs = [base or SUPPLEMENT_COMMIT]
    if revision is not None:
        refs.append(revision)
    return not git("diff", "--no-ext-diff", "--no-textconv", "--name-only", *refs, "--", *paths)


def current_project_matches(project, intake, update, revision=None):
    """Check the reviewed tree and its exact differences from intake."""
    expected, files = update
    ref = revision or git("rev-parse", "--verify", "HEAD").strip()
    actual = git("rev-parse", "--verify", f"{ref}:{project}").strip()
    if actual != expected:
        return False
    changed = git("diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                  "--name-only", intake, actual, "--").splitlines()
    if tuple(changed) != files:
        return False
    return revision is not None or reviewed_inputs_match([project], base=ref)


def check_supplement(row, commit):
    """Bind the current build inputs to an independently pinned advisory and project."""
    advisory = row["advisory"]
    adapter = f"cve/{advisory}/http-request-filter"
    candidate = f"{adapter}/epatch/candidate.json"
    plan = json.loads(git("cat-file", "blob", f"{commit}:{candidate}"))
    module = project_name(plan)
    source = current_source(plan, plan["eligibility"]).as_posix()
    project = f"projects/{module}" if plan["eligibility"] == "local" else None
    project_tree = git("rev-parse", "--verify", f"{commit}:{project}").strip() if project else ""
    if (plan["advisory"] != advisory or plan["source"] != source
            or plan["source_sha256"] != row["pinned_module_sha256"]
            or row["pinned_project_tree_sha"] != project_tree
            or plan["sdk_archive_sha256"] != SDK_ARCHIVE or row["pinned_sdk_sha256"] != SDK_ARCHIVE
            or plan["sdk_manifest_sha256"] != SDK_MANIFEST):
        raise ValueError(f"{advisory}: supplemental source or SDK pin mismatch")
    hold = GUARD_HOLDS.get(advisory)
    if (hold or plan.get("guard_hold") or not project) and (
            row["qualification_status"] != "blocked" or not hold or plan.get("guard_hold") != hold
            or row["qualification_note"] != hold):
        raise ValueError(f"{advisory}: preserve the recorded deployment hold")

    # Changing the ledger status regenerates the unsigned plan and documentation.
    # All build inputs, including the CLI project outside cve/ and its SDK, stay pinned.
    paths = [f"{adapter}/module.toml", f"{adapter}/epatch/epatch.toml.in",
             "projects/sdk", "projects/.gitignore"]
    replacement = REVIEWED_PROJECTS.get(advisory)
    if not replacement:
        paths.append(project or source)

    def matches(revision=None):
        return reviewed_inputs_match(paths, revision, base=commit) and (
            not replacement or current_project_matches(project, project_tree, replacement, revision))

    plan["migration"] = row["qualification_status"]
    expected = (json.dumps(plan, indent=2, sort_keys=True) + "\n").encode()
    for name, digest in ((candidate, sha256(expected).hexdigest()), (source, plan["source_sha256"])):
        path = ROOT / name
        if path.resolve() != path or not path.is_file() or sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"{advisory}: changed supplemental input {name}")
    if not matches():
        raise ValueError(f"{advisory}: supplemental project or SDK differs from reviewed inputs")
    if row["qualification_status"] in {"qualified", "published"}:
        ref = row["release_source_commit"]
        if (row.get("release_mode") != RUNTIME_MODE or row["package_name"] != module
                or row["package_version"] != plan["candidate_version"] or row["abi_sdk_sha256"] != SDK_ARCHIVE
                or git("cat-file", "-t", ref).strip() != "commit" or not matches(ref)):
            raise ValueError(f"{advisory}: signed Runtime differs from reviewed release inputs")
    return {
        "advisory": advisory, "qualification_status": row["qualification_status"],
        "source_commit": commit, "source_tree": row["pinned_source_tree_sha"], "source": source,
        "project_tree": replacement[0] if replacement else project_tree,
        "source_sha256": plan["source_sha256"],
        "sdk_archive_sha256": SDK_ARCHIVE, "inventory_row_sha256": inventory_row_sha256(row),
    }


def check_inventory(path, sources, *, owners=None, supplement=None):
    """Reserve release evidence for qualified rows and keep release identities distinct."""
    errors = []
    statuses = {}
    seen = set()
    release_owners = {} if owners is None else owners
    later = supplement is not None
    columns = FIELDS.union(SOURCE_PINS) if later else FIELDS
    if path.is_symlink() or not path.is_file():
        raise ValueError("inventory must be a regular file")
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle, strict=True)
        header = set(reader.fieldnames or ())
        if header not in (columns, columns.union(RUNTIME_COLUMNS)) or len(reader.fieldnames or ()) != len(header):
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
            if advisory not in sources:
                errors.append(f"{advisory}: advisory not in the pinned Git tree")
            elif (
                row["source_path"] != f"cve/{advisory}"
                or (row["pinned_source_commit"], row["pinned_source_tree_sha"]) != sources[advisory]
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
            if later and not errors:
                supplement.append(check_supplement(row, sources[advisory][0]))

    errors.extend(f"{advisory}: missing from the inventory" for advisory in sorted(sources.keys() - seen))
    return errors, statuses


def main():
    """Validate the ledger and its inputs, then print counts or the pinned input manifest."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=MIGRATION)
    parser.add_argument("--supplemental-inventory", type=Path, default=SUPPLEMENT)
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--source-commit", action="store_true", help="Print the pinned source commit")
    output.add_argument("--supplemental-commit", action="store_true", help="Print the first supplemental commit")
    output.add_argument("--source-commits", action="store_true", help="List all intake commits, one per line")
    output.add_argument("--source-manifest", action="store_true", help="Print both pinned inventories as JSON")
    args = parser.parse_args()
    if args.source_commits:
        print(SOURCE_COMMIT)
        for commit, _ in SUPPLEMENT_SNAPSHOTS:
            print(commit)
        return 0
    if args.source_commit or args.supplemental_commit:
        print(SOURCE_COMMIT if args.source_commit else SUPPLEMENT_COMMIT)
        return 0

    try:
        directories = source_directories(SOURCE_COMMIT, SOURCE_TREE)
        if len(directories) != 300:
            raise ValueError("missing original advisory directories")
        original = {name: (SOURCE_COMMIT, tree) for name, tree in directories.items()}
        additions = supplemental_sources(directories)
        owners, supplement = {}, []
        errors, statuses = check_inventory(args.inventory, original, owners=owners)
        extra_errors, extra_statuses = check_inventory(
            args.supplemental_inventory, additions, owners=owners, supplement=supplement)
        errors.extend(extra_errors)
        input_errors, inputs = check_source_inputs(directories)
    except (OSError, ValueError, csv.Error, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
    if errors or input_errors:
        parser.exit(1, "\n".join(errors + input_errors) + "\n")
    if args.source_manifest:
        print(json.dumps({
            "source_commit": SOURCE_COMMIT,
            "source_tree": SOURCE_TREE,
            "supplemental": {
                "source_commit": SUPPLEMENT_COMMIT, "source_tree": SUPPLEMENT_TREE,
                "snapshots": [{"commit": c, "tree": t} for c, t in SUPPLEMENT_SNAPSHOTS],
                "advisories": sorted(supplement, key=lambda entry: entry["advisory"]),
            },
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
        extra = Counter(extra_statuses.values())
        print("Supplemental inventory — " + ", ".join(f"{extra[status]} {status}" for status in STATUSES))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
