#!/usr/bin/env python3
"""Check unsigned catalogue inputs offline. Report release gaps without publishing."""

import argparse
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tomllib

sys.dont_write_bytecode = True

import local_projects
from catalogue_public import verify_public_tree

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
SDK = runpy.run_path(str(SCRIPTS / "prepare-sdk-catalogue.py"))
BUNDLES = runpy.run_path(str(SCRIPTS / "check-bundles.py"))
LEAN = runpy.run_path(str(SCRIPTS / "check-lean-proofs.py"))
RELEASE = runpy.run_path(str(SCRIPTS / "finalize-epatch-catalogue.py"))
SCHEMA = "eden.catalogue.readiness.v2"

# Reviewed product declarations, independent of the module and migration ledger.
# Recheck the affected product fields and the project together before clearing a warning.
CVE_RECORDS = "ab3194f5bff1c305517e8144605f838996d36ac1"
MISSING_PRODUCT = (
    "missing_product",
    "The reviewed record lacks a named software target. Confirm the vendor, product "
    "and affected versions from a primary source before selecting a Registry entry.",
)
SOFTWARE_REVIEWS = {
    "CVE-2014-8361": MISSING_PRODUCT,
    "CVE-2015-5468": MISSING_PRODUCT,
    "CVE-2016-10972": MISSING_PRODUCT,
    "CVE-2022-25486": MISSING_PRODUCT,
    "CVE-2023-22894": MISSING_PRODUCT,
    "CVE-2025-28137": MISSING_PRODUCT,
    "CVE-2025-69985": MISSING_PRODUCT,
    "CVE-2026-36356": MISSING_PRODUCT,
    "CVE-2026-106931": (
        "scope_review",
        "Confirm which SiteGuard edition and operation the module can cover on the HTTP listener.",
    ),
    "CVE-2026-116468": (
        "scope_review",
        "The project names WildFly. The record lists Keycloak packages. Verify the exact "
        "component and its behavior before claiming coverage.",
    ),
    "CVE-2026-121683": (
        "scope_review",
        "Reconcile the affected Ivanti versions with the vendor before declaring a range.",
    ),
    "CVE-2026-27175": (
        "scope_review",
        "Identify the tested MajorDoMo release and affected range. A wildcard alone is insufficient.",
    ),
    "CVE-2026-9852": (
        "scope_review",
        "The project names RTU500. The record lists MicroSCADA SYS600. Verify the exact "
        "product and its behavior before claiming coverage.",
    ),
    "CVE-2026-126082": (
        "rejected_id",
        "The issuer rejected this identifier. Exclude it from publication and review any replacement separately.",
    ),
    "CVE-2026-88772": (
        "protocol_mismatch",
        "The affected protocol differs from the project listener. Verify a matching module and listener first.",
    ),
}


def software_review(name):
    """Return a known declaration gap. Absence conveys no evidence of eligibility."""
    if name not in SOFTWARE_REVIEWS:
        return None
    code, guidance = SOFTWARE_REVIEWS[name]
    _, year, number = name.split("-")
    record = (f"https://github.com/CVEProject/cvelistV5/blob/{CVE_RECORDS}/"
              f"cves/{year}/{number[:-3]}xxx/{name}.json")
    return {"code": code, "guidance": guidance, "record": record}


# These actions apply to the ledger entry only. A new SDK candidate never
# inherits a previous version's qualification, receipt or proof.
ACTIONS = {
    "needs_intake": "Request separate release intake for this advisory and its SDK source digest.",
    "held": "Resolve the recorded hold before preparing a release.",
    "awaiting_qualification": "Review the target and qualify the exact release inputs.",
    "missing_inputs": "Supply the missing signed inputs to the private release planner.",
    "reconciliation_required": "Reconcile the existing attempt before another upload.",
    "runtime_readback_required": "Verify the entitled download by immutable version with --reconcile-runtime.",
    "already_published": "Compare the recorded version and digest before proposing a new release.",
}


def git(*args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args], cwd=ROOT, stderr=subprocess.PIPE, text=True
    ).strip()


def additions(base, records):
    """Compare actual working files, including additions before the first commit."""
    if not base.strip():
        raise ValueError("empty comparison base")
    commit = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}")
    paths = set(git("ls-tree", "-r", "--name-only", commit, "--", "cve").splitlines())
    return commit, {name for name in records if f"cve/{name}/README.md" not in paths}


def describe(row, previous, added):
    name = row["advisory"]
    adapter = ROOT / "cve" / name / "http-request-filter"
    manifest = tomllib.loads((adapter / "epatch/epatch.toml.in").read_text(encoding="utf-8"))
    compatibility = manifest["compatibility"]
    status = previous["status"] if previous else "needs_intake"
    action = ACTIONS[status]
    if previous and previous.get("release_mode") == RELEASE["RUNTIME_MODE"] and status == "missing_inputs":
        action = "Supply the signed Runtime inputs and verify the independent readback with --reconcile-runtime."
    hold = SDK["GUARD_HOLDS"].get(name)
    if hold:
        action = f"Do not deploy. {hold} Review the guard limits before requalification."
    if row["profile"] == SDK["HTTP3"]:
        action += " Use the HTTP/3 producer for release. SDK compatibility alone is insufficient."
    return {
        "source": "checked",
        "package_schema": row["schema_version"],
        "new_since_base": name in added if added is not None else None,
        "module": row["module"],
        "candidate_version": row["candidate_version"],
        "source_sha256": row["source_sha256"],
        "guard_source": row["source"],
        "notice": row["notice"],
        "guard_hold": hold,
        "software_review": software_review(name),
        "sdk": compatibility["sdk_requirement"],
        "target": compatibility["native_manifest"]["target"],
        "profile": row["profile"],
        "abi_version": row["abi_version"],
        "evidence": {
            "lean_source_binding": name in LEAN["REVIEWED"],
            "reproduction_record_present": (adapter / "evidence/reproduction-pack.json").is_file(),
        },
        "intake": status,
        "inventory": previous.get("inventory", "migration") if previous else None,
        "note": previous["qualification_note"] if previous else None,
        "next_action": action,
    }


def route_listener_overlap(name, local):
    """Count only identical requests in this module's verified target run."""
    if not local["route_samples"] or local["target_listener"] in ("pending", "unavailable"):
        return None
    # local_projects.verify already checked each project case against every
    # listener phase. Keep that binding when reading the project cases again.
    raw = local_projects.read(ROOT / local["path"] / "vectors.json")
    if local_projects.digest(raw) != local["vectors_sha256"]:
        raise ValueError(f"{name}: project cases changed during the listener comparison")
    installed = {case["request"]: case["expected"] for case in json.loads(raw)}
    matches = []
    for case in local_projects.route_samples()[name]["vectors"]:
        decision = installed.get(case["request"])
        if decision is not None:
            if decision != case["expected"]:
                raise ValueError(f"{name}: route sample and listener case disagree on the same request")
            matches.append(decision)
    return {"cases": len(matches), "refused": matches.count("refuse")}


def publication_action(row):
    """Explain the next review without changing a qualification or authorizing a write."""
    local = row["local"]
    if local["status"] in ("withdrawn", "edits"):
        return local["next_step"]
    if review := local["supplemental_review"]:
        follow_up = ("Recheck the application and module." if row["intake"] == "awaiting_qualification"
                     and not row["guard_hold"] else row["next_action"])
        return f"Do not publish or deploy. {review} {follow_up}"
    if row["intake"] != "awaiting_qualification" or row["guard_hold"] or not local["path"]:
        return row["next_action"]
    if warning := row["software_review"]:
        return warning["guidance"]
    if local["ordinary_refusal_warning"]:
        return "Review the refused ordinary request with the application owner before release."
    if local["route_samples"]:
        action = "Check the refused synthetic route samples against the application before release."
        if local["continuations_only"]:
            action += " Add a reviewed refusal or edit case and replay it on the target listener."
        return action
    if local["continuations_only"]:
        return "Add a reviewed refusal or edit case and replay it on the target listener before release."
    if local["target_listener"] not in ("both_decisions", "block_and_sanitize"):
        return "Verify the signed file on the target listener. See projects/PREVIEW.md."
    return ("Review the application and software target. For public distribution, check the output of "
            "eden patch whoami --public and qualify the exact signed package, source, targets "
            "and activation receipt. See docs/epatch-batch-release.md.")


def compare_file(path, label, size, sha256):
    """Compare a regular file with the reviewed release without running or extracting it."""
    if not path.is_file():
        raise ValueError(f"Expected a regular file for {label}")
    with path.open("rb") as stream:
        if os.fstat(stream.fileno()).st_size != size:
            raise ValueError(f"{label} byte count differs from the release target")
        if hashlib.file_digest(stream, "sha256").hexdigest() != sha256:
            raise ValueError(f"{label} SHA-256 differs from the release target")


def verify_cli(path):
    """Match the executable itself, independent of the compressed installer."""
    expected = local_projects.release_target()["cli"]
    compare_file(path, "Eden CLI executable", expected["binary_size_bytes"], expected["binary_sha256"])
    return expected


def verify_archive(path):
    """Compare the original downloaded bytes without loading the image."""
    expected = local_projects.release_target()["sphinx"]
    compare_file(path, "Sphinx archive", expected["size_bytes"], expected["sha256"])
    return expected


def check(args):
    stage = "cli"
    try:
        executable = verify_cli(args.cli) if args.cli else None
        stage = "image"
        archive = verify_archive(args.image) if args.image else None
        stage = "sdk"
        records = SDK["catalogue"]()
        SDK["verify_index"](records)
        if args.advisory is not None and args.advisory not in records:
            raise ValueError("unknown advisory in proof/sdk-catalogue.csv")
        stage = "layouts"
        SDK["layouts"](ROOT, records, SDK["candidate_bytes"], SDK["HTTP3"])
        stage = "projects"
        projects = local_projects.verify(records)
        project_version = local_projects.version()
        stage = "base"
        base, added = additions(args.base, records) if args.base is not None else (None, None)
        stage = "bundles"
        _, errors = BUNDLES["check_bundles"](added or set())
        if errors:
            raise ValueError("\n".join(errors))
        stage = "public"
        measured = verify_public_tree(records, BUNDLES["REQUIRED_EVIDENCE_FILES"], projects)
        stage = "inventory"
        code, message = RELEASE["run"]([sys.executable, "-B", RELEASE["INVENTORY_CHECK"]])
        if code:
            raise ValueError(message)
        LEAN["source_proofs"](records)
        stage = "intake"
        ledger = RELEASE["Ledger"]()
        plan = RELEASE["batch_plan"](sorted(ledger.by_advisory), ledger, None, None)
        entries = plan["advisories"]
        if entries.keys() - records.keys():
            raise ValueError("migration entry missing from SDK catalogue")
        if SOFTWARE_REVIEWS.keys() - records.keys():
            raise ValueError("software review refers to an unknown advisory")
        rows = {}
        for name, (row, _) in records.items():
            previous = entries.get(name)
            if row["migration"] != (previous["qualification_status"] if previous else None):
                raise ValueError(f"{name}: SDK and ledger status disagree")
            if args.advisory is None or args.advisory == name:
                rows[name] = describe(row, previous, added)
                local = projects[name]
                rows[name]["local"] = dict(local, route_listener_overlap=route_listener_overlap(name, local))
                rows[name]["next_action"] = publication_action(rows[name])
        return {
            "schema": SCHEMA, "ok": True, "base": base,
            "sdk_archive_sha256": SDK["SDK_ARCHIVE"],
            "sdk_manifest_sha256": SDK["SDK_MANIFEST"],
            "local_version": project_version,
            "measured_versions": measured,
            "matched_cli": executable,
            "matched_archive": archive,
            "local_sdk_archive_sha256": local_projects.ARCHIVE,
            "local_sdk_manifest_sha256": local_projects.MANIFEST,
            "local_counts": dict(Counter(row["local"]["status"] for row in rows.values())),
            "cli_counts": dict(Counter(row["local"]["cli"] for row in rows.values())),
            "software_review_counts": dict(Counter(row["software_review"]["code"]
                                                   for row in rows.values() if row["software_review"])),
            "continuations_only_count": sum(row["local"]["continuations_only"] is True for row in rows.values()),
            "target_listener_counts": dict(Counter(row["local"]["target_listener"] for row in rows.values())),
            "service_fixture_counts": dict(Counter(row["local"]["service_fixture"] for row in rows.values())),
            "sphinx_release_counts": dict(Counter(row["local"]["sphinx_release"] for row in rows.values())),
            "preview_counts": dict(Counter(row["local"]["preview"] for row in rows.values())),
            "scope": "unsigned_sources",
            "counts": dict(Counter(entry["intake"] for entry in rows.values())),
            "inventory_counts": {group: dict(Counter(r["intake"] for r in rows.values()
                                                      if r["inventory"] == group))
                                 for group in ("migration", "supplemental")},
            "advisories": rows,
        }
    except (OSError, ValueError, KeyError, TypeError, AttributeError, csv.Error,
            subprocess.CalledProcessError) as error:
        hints = {
            "cli": "Check the eden path and compare the signed Linux AMD64 executable with "
                   "proof/release-target.json. If the release changed, refresh the branch measurements.",
            "image": "Use the original download named in proof/release-target.json. Do not load a mismatch.",
            "sdk": "Review the SDK sources and regenerate the index with --emit-index.",
            "layouts": "Check the advisory summary and link, then regenerate with --write-layouts.",
            "projects": "Check the source and expected cases against projects/README.md before regenerating.",
            "base": "Choose an existing local base commit.",
            "bundles": "Fix the indicated bundle metadata or evidence.",
            "public": "Check article links, current controls, module files and public documentation.",
            "inventory": "Check the pinned Git history, ledger and source proof bindings.",
            "intake": "Reconcile the SDK index, software reviews and recorded migration entries.",
        }
        message = str(error).replace(str(ROOT) + "/", "")
        return {"schema": SCHEMA, "ok": False, "stage": stage,
                "error": message, "next_action": hints[stage]}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--base", help="local PR base commit for new-entry evidence rules")
    parser.add_argument("--cli", type=Path, metavar="EXECUTABLE",
                        help="compare the local eden binary with the recorded CLI size and SHA-256")
    parser.add_argument("--image", type=Path, metavar="ARCHIVE",
                        help="compare a local OCI archive with the recorded Sphinx size and SHA-256")
    parser.add_argument("--advisory", help="show a single CVE or GHSA after validating the whole catalogue")
    parser.add_argument("--json", action="store_true", help="print a versioned JSON report")
    args = parser.parse_args()
    # A source check must never fetch missing Git objects or prompt for access.
    os.environ.update(GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0")
    report = check(args)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    elif not report["ok"]:
        print(f'{report["stage"]} check failed. {report["error"]}\n{report["next_action"]}', file=sys.stderr)
    else:
        rows = report["advisories"]
        cli = report["measured_versions"]["cli"]
        target = report["measured_versions"]["sphinx_target"]
        historical_cli = report["measured_versions"]["sphinx_release_cli"]
        released = report["measured_versions"]["sphinx_release"]
        sphinx = report["measured_versions"]["sphinx"]
        listener_cli = report["measured_versions"]["listener_cli"]
        print("Checked unsigned sources across the catalogue.")
        if report["matched_cli"]:
            print(f"Eden CLI {cli} executable matched. No CLI executed.")
        if report["matched_archive"]:
            print(f"Sphinx Full {target} archive matched. No image loaded.")
        held = sum(row["guard_hold"] is not None for row in rows.values())
        if held:
            print(f"Deployment holds on current guards: {held}. Inspect guard_hold in --json.")
        withdrawn = report["local_counts"].get("withdrawn", 0)
        if withdrawn:
            print(f"Withdrawn case studies: {withdrawn}. Do not deploy the withdrawn modules.")
        print("  ".join(f"{count} {state}" for state, count in sorted(report["counts"].items())))
        for group, counts in report["inventory_counts"].items():
            if counts:
                print(f'{group.title()} · ' + "  ".join(f"{n} {s}" for s, n in sorted(counts.items())))
        if report["base"] is None:
            print("No comparison base. Supply --base for new-entry evidence requirements.")
        if args.advisory:
            row = rows[args.advisory]
            local = row["local"]
            review = row["software_review"]
            if review:
                print(f'Publication warning · {review["code"]} · {review["guidance"]}')
                print(f'Reviewed record · {review["record"]}')
            print(f'Current source · {local["source"]}')
            if local["path"]:
                print(f'Local HTTP/1 · {local["path"]} · {local["cases"]} cases · '
                      f'{local["refusal_cases"]} expected refusals · {local["edit_cases"]} expected edits')
                print("Project actions · " + ", ".join(local["project_actions"]))
                if local["continuations_only"]:
                    print("The project cases only exercise continued traffic. Add a reviewed protection case.")
                if local["ordinary_refusal_warning"]:
                    print("An ordinary request was refused in prior tests. Review legitimate traffic in shadow mode.")
                if samples := local["route_samples"]:
                    print(f'The emulator refused {samples["refused"]} of {samples["cases"]} route samples. '
                          'Check what your application accepts before enforcement.')
                    overlap = local["route_listener_overlap"]
                    if overlap is None:
                        print("No matching target listener run for this project.")
                    else:
                        print(f'Target listener overlap · {overlap["cases"]} of {samples["cases"]} route samples also tested, '
                              f'{overlap["refused"]} refused in enforcement.')
                    print(f"python3 -B scripts/measure-projects.py --route-samples --advisory {args.advisory}")
                print(local["next_step"])
                print(f'eden patch build {local["path"]}')
                print(f'eden patch test {local["path"]}')
            else:
                print(f'Local project unavailable ({local["status"]}). {local["next_step"]}')
            print(f'Recorded CLI {cli} offline · {local["cli"]}')
            print(f'Sphinx Full {target} listener · {local["target_listener"]}')
            print(f'Earlier Sphinx {released} with CLI {historical_cli} · {local["sphinx_release"].replace("_", " ")}')
            print(f'Isolated Service test fixture · {local["service_fixture"]}')
            print(f'Sphinx {sphinx} preview with CLI {listener_cli} · {local["preview"].replace("_", " ")}')
            print(f'{args.advisory} · SDK {row["sdk"]} · {row["target"]} · {row["profile"]} · ABI {row["abi_version"]}')
            if row["notice"]:
                print(row["notice"])
            lean = "checked" if row["evidence"]["lean_source_binding"] else "unavailable"
            print(f'Lean source binding {lean}')
            if row["note"]:
                print(row["note"])
            print(row["next_action"])
        else:
            counts = report["local_counts"]
            print(f'Local projects {report["local_version"]} · ' +
                  "  ".join(f"{count} {state}" for state, count in sorted(counts.items())))
            print(f"Recorded CLI {cli} offline · " + "  ".join(
                f'{count} {state}' for state, count in sorted(report["cli_counts"].items())))
            checked = [row["local"] for row in rows.values() if row["local"]["cli"] == "passed"]
            cases = sum(item["cases"] for item in checked)
            refused = sum(item["refusal_cases"] for item in checked)
            edits = sum(item["edit_cases"] for item in checked)
            print(f"Recorded project cases {cases:,} · {cases - refused - edits:,} continued · "
                  f"{refused:,} refused · {edits:,} proposed edits")
            print(f'The supplied cases only exercise continued traffic in {report["continuations_only_count"]} projects.')
            reviews = report["software_review_counts"]
            if reviews:
                print(f'Review software targets for {sum(reviews.values())} entries before publication. '
                      'See software_review in --json.')
            unresolved = sum(bool(row["local"]["supplemental_review"]) for row in rows.values())
            if unresolved:
                print(f"Do not publish or deploy {unresolved} projects with unresolved supplemental checks. "
                      "See local.supplemental_review in --json.")
            warnings = sum(row["local"]["ordinary_refusal_warning"] for row in rows.values())
            if warnings:
                print(f"Review ordinary refusals in {warnings} projects. See docs/verification/request-compatibility.md.")
            samples = [r["local"]["route_samples"] for r in rows.values() if r["local"]["route_samples"]]
            if samples:
                print(f'Separate route samples · {sum(r["refused"] for r in samples)} of '
                      f'{sum(r["cases"] for r in samples)} refused across {len(samples)} projects.')
                overlaps = [r["local"]["route_listener_overlap"] for r in rows.values()
                            if r["local"]["route_listener_overlap"] is not None]
                print(f'Target listener overlap · {sum(r["cases"] for r in overlaps)} of '
                      f'{sum(r["cases"] for r in samples)} route samples also tested, '
                      f'{sum(r["refused"] for r in overlaps)} refused in enforcement. '
                      f'Projects without a matching listener run · {len(samples) - len(overlaps)}.')
            print(f"Sphinx Full {target} listener · " + "  ".join(
                f"{count} {state}" for state, count in sorted(report["target_listener_counts"].items())))
            print(f"Earlier Sphinx {released} with CLI {historical_cli} · " + "  ".join(
                f'{count} {state.replace("_", " ")}' for state, count in sorted(report["sphinx_release_counts"].items())))
            print("Isolated Service test fixture · " + "  ".join(
                f'{count} {state}' for state, count in sorted(report["service_fixture_counts"].items())))
            print(f"Sphinx {sphinx} preview with CLI {listener_cli} · " + "  ".join(
                f'{count} {state.replace("_", " ")}' for state, count in sorted(report["preview_counts"].items())))
            print("Use --advisory ID for the next step or --json for all records.")
        print("No build, proof replay, signing or Registry check performed.")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
