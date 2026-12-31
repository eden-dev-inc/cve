#!/usr/bin/env python3
"""Check a private ten-position application batch and independently pinned receipts offline."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from application_selection import check, unique

PROFILE = "application-readiness-v1"
BUILD = {"application_sha256", "dependencies_sha256", "configuration_sha256", "state_sha256"}
ATTESTATIONS = {"affected_edition", "synthetic_only", "no_external_access", "private_listener",
                "clean_reset", "installed", "independent_package_read"}
RECEIPT = {"case_sha256", "operator", "reviewer", "observations_sha256", "runtime_sha256",
           "sphinx_archive_sha256", "workflow_results", "regression", *BUILD, *ATTESTATIONS}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sha(value):
    check(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "invalid SHA-256")
    return value


def label(value):
    check(isinstance(value, str) and re.fullmatch("[a-z0-9][a-z0-9_-]{0,63}", value),
          "use distinct canonical labels")
    return value


def exact(item, fields):
    check(isinstance(item, dict) and item.keys() == fields, "unexpected or missing fields")


def read(path, expected):
    raw = path.read_bytes()
    check(digest(raw) == sha(expected), "input digest mismatch")
    data = json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: check(False, "invalid number"))
    check(isinstance(data, dict), "expected object")
    return data


def receipt_status(case, pin, receipt):
    if receipt is None:
        return ["missing installed observations", "missing independent regression"]
    exact(receipt, RECEIPT)
    check(receipt["case_sha256"] == pin, "receipt belongs to another case")
    check(label(receipt["operator"]) != label(receipt["reviewer"]), "same reviewer and operator")
    for key in (*BUILD, "observations_sha256", "runtime_sha256", "sphinx_archive_sha256"):
        sha(receipt[key])
    blockers = []
    for key in sorted(ATTESTATIONS):
        check(type(receipt[key]) is bool, "expected boolean")
        if not receipt[key]:
            blockers.append(key)
    for key in ("runtime_sha256", "sphinx_archive_sha256"):
        if case[key] != receipt[key]:
            blockers.append(key)
    outcomes = receipt["workflow_results"]
    exact(outcomes, set(case["workflows"]))
    for name, result in sorted(outcomes.items()):
        exact(result, {"initial", "baseline", "protected", "reset"})
        for value in result.values():
            sha(value)
        if (result["initial"] != receipt["state_sha256"]
                or result["reset"] != receipt["state_sha256"]):
            blockers.append("state drift " + name)
        expected = case["workflows"][name]
        if result["baseline"] != expected or result["protected"] != expected:
            blockers.append("legitimate behavior " + name)
    regression = receipt["regression"]
    if regression is None:
        blockers.append("missing independent regression")
    else:
        exact(regression, {"record_sha256", "confirmed", "protected"})
        sha(regression["record_sha256"])
        for key in ("confirmed", "protected"):
            check(type(regression[key]) is bool, "invalid regression flag")
            if not regression[key]:
                blockers.append("regression " + key)
    return blockers


def audit(directory, plan_sha256, review_sha256=None):
    plan = read(directory / "plan.json", plan_sha256)
    exact(plan, {"profile", "panel_sha256", "start", "cases"})
    check(plan["profile"] == PROFILE, "unknown readiness profile")
    start = plan["start"]
    check(type(start) is int and start in range(1, 100, 10), "invalid batch start")
    panel = read(directory / "panel.json", plan["panel_sha256"])
    check(panel.get("profile") == "application-selection-v1"
          and panel.get("evidence_digests_checked") is True, "unverified selection")
    rows = panel.get("primary")
    check(isinstance(rows, list) and len(rows) == 100, "incomplete selection")
    identities = {}
    for pos, row in enumerate(rows, 1):
        check(isinstance(row, dict) and type(row.get("position")) is int
              and row["position"] == pos, "selection position mismatch")
        cve = row.get("id")
        check(isinstance(cve, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve)
              and cve not in identities, "invalid selection identity")
        app = row.get("application")
        check(isinstance(app, str) and app.strip(), "missing product")
        identities[cve] = app
    selected = rows[start-1:start+9]
    ids = {r["id"] for r in selected}
    exact(plan["cases"], ids)
    receipts = {}
    if review_sha256 is not None:
        review = read(directory / "review.json", review_sha256)
        exact(review, {"plan_sha256", "receipts"})
        check(review["plan_sha256"] == plan_sha256, "stale review")
        receipts = review["receipts"]
        check(isinstance(receipts, dict) and receipts.keys() <= ids, "foreign receipt")
    results = []
    for entry in selected:
        cve = entry["id"]
        pos = entry["position"]
        pin = sha(plan["cases"][cve])
        case = read(directory / f"{pos:03}.json", pin)
        exact(case, {"id", "application", "specification_sha256", "runtime_sha256",
                     "sphinx_archive_sha256", "workflows"})
        check(case["id"] == cve and case["application"] == identities[cve], "case identity mismatch")
        for key in ("specification_sha256", "runtime_sha256", "sphinx_archive_sha256"):
            sha(case[key])
        spec = read(directory / f"{pos:03}.spec.json", case["specification_sha256"])
        check(spec.get("id") == cve and spec.get("application") == case["application"],
              "specification identity mismatch")
        workflows = case["workflows"]
        check(isinstance(workflows, dict) and workflows, "empty workflow set")
        exact(spec.get("workflows"), set(workflows))
        for name, expected in workflows.items():
            label(name)
            content = spec["workflows"][name]
            check(isinstance(content, dict) and isinstance(content.get("expected"), dict)
                  and content["expected"], "missing expected outcome")
            canonical = json.dumps(content["expected"], sort_keys=True, separators=(",", ":"),
                                   allow_nan=False).encode()
            check(sha(expected) == digest(canonical), "expected outcome mismatch")
        blockers = receipt_status(case, pin, receipts.get(cve))
        results.append(dict(position=pos, id=cve, workflows=len(workflows), blockers=blockers,
                            eligible=not blockers))
    return dict(profile=PROFILE, plan_sha256=plan_sha256, review_sha256=review_sha256,
                eligible=sum(r["eligible"] for r in results), cases=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--review-sha256")
    args = parser.parse_args()
    try:
        result = audit(args.directory, args.plan_sha256, args.review_sha256)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(result["eligible"] != 10)


if __name__ == "__main__":
    raise SystemExit(main())
