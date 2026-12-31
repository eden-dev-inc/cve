#!/usr/bin/env python3
"""Select a private application panel from reviewed metadata, without running any application."""
import argparse
from collections import Counter
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import re

PRIMARY, RESERVES, CRITICAL_GOAL = 100, 30, 80
DIMENSIONS = {"weakness": 20, "remediation": 20, "ecosystem": 10}
IMPACT = {"none": 0, "low": 1, "high": 2}
COMMON = {"id", "evidence_sha256"}
REVIEW = {"application", "cvss", "impact", "standalone", "open_source",
          "affected_release", "sphinx_http1", *DIMENSIONS}


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def unique(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), "duplicate JSON field")
    return obj


def read_inventory(raw):
    """Validate a complete decision register. An evidence digest identifies a separate private record."""
    data = json.loads(raw, object_pairs_hook=unique)
    check(isinstance(data, dict) and data.keys() == {"catalogue", "count", "rows"}, "bad register")
    check(isinstance(data["catalogue"], str) and re.fullmatch("[0-9a-f]{40}", data["catalogue"]),
          "expected a pinned catalogue commit")
    rows = data["rows"]
    check(isinstance(rows, list) and rows and type(data["count"]) is int and len(rows) == data["count"],
          "incomplete inventory")
    indexed = {}
    for row in rows:
        check(isinstance(row, dict) and COMMON <= row.keys(), "missing identity")
        cve = row["id"]
        check(isinstance(cve, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve), "invalid CVE")
        check(cve not in indexed, "duplicate CVE " + cve)
        indexed[cve] = row
        digest = row["evidence_sha256"]
        check(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest), "invalid evidence " + cve)
        if "excluded" in row:
            check(row.keys() == COMMON | {"excluded"} and isinstance(row["excluded"], str)
                  and row["excluded"].strip(), "invalid exclusion " + cve)
            continue
        check(row.keys() == COMMON | REVIEW, "invalid review " + cve)
        for field in ("standalone", "open_source", "affected_release", "sphinx_http1"):
            check(row[field] is True, "ineligible " + field + " for " + cve)
        for field in ("application", *DIMENSIONS):
            value = row[field]
            check(isinstance(value, str) and value and value == " ".join(value.casefold().split()),
                  "expected canonical " + field + " for " + cve)
        check(isinstance(row["cvss"], str) and re.fullmatch(r"(?:[4-9]\.[0-9]|10\.0)", row["cvss"]),
              "expected Medium or higher CVSS base score for " + cve)
        check(isinstance(row["impact"], list) and len(row["impact"]) == 3
              and all(isinstance(x, str) and x in IMPACT for x in row["impact"]), "invalid CIA " + cve)
    return data["catalogue"], indexed


def check_evidence(path, rows):
    """Bind each register entry to one opaque evidence line in the same order."""
    with path.open("rb") as evidence:
        for cve, row in rows.items():
            line = evidence.readline().removesuffix(b"\n")
            check(line and hashlib.sha256(line).hexdigest() == row["evidence_sha256"],
                  "missing or mismatched evidence for " + cve)
        check(not evidence.read(1), "unexpected extra evidence")


def severity(row):
    value = Fraction(row["cvss"])
    return "Critical" if value >= 9 else "High" if value >= 7 else "Medium"


def impact_points(row):
    return 4 * Fraction(row["cvss"]) + Fraction(10 * sum(IMPACT[i] for i in row["impact"]), 6)


def select(rows, primary=PRIMARY, reserves=RESERVES):
    """Rank by marginal coverage, using original CVE IDs to resolve exact ties."""
    remaining = {c: row for c, row in rows.items() if "excluded" not in row}
    bands = {c: severity(r) for c, r in remaining.items()}
    fixed = {c: impact_points(r) for c, r in remaining.items()}
    seen = {k: Counter() for k in DIMENSIONS}
    techniques = {}
    ranked = []
    while remaining and len(ranked) < primary + reserves:
        options = []
        for cve, row in remaining.items():
            used = techniques.get(row["application"], set())
            if len(used) == 2 or row["remediation"] in used:
                continue
            if bands[cve] == "Medium" and all(seen[k][row[k]] for k in ("weakness", "remediation")):
                continue
            variety = sum(Fraction(weight, 1 + seen[k][row[k]]) for k, weight in DIMENSIONS.items())
            # Exhaust eligible Critical cases first. A repeat must test another technique.
            tier = {"Critical": 0, "High": 1, "Medium": 2}[bands[cve]]
            options.append((tier, bool(used), -fixed[cve] - variety, -fixed[cve], cve))
        if not options:
            break
        _, _, negative, _, cve = min(options)
        row = remaining.pop(cve)
        techniques.setdefault(row["application"], set()).add(row["remediation"])
        for k in seen:
            seen[k][row[k]] += 1
        ranked.append(dict(id=cve, severity=bands[cve], application=row["application"],
                           criticality=str(fixed[cve]), variety=str(-negative - fixed[cve])))
    return ranked[:primary], ranked[primary:]


def report(raw, rejected=(), evidence=None):
    catalogue, rows = read_inventory(raw)
    if evidence is not None:
        check_evidence(evidence, rows)
    panel, reserves = select(rows)
    original = panel + reserves
    reserve_shortfall = RESERVES - len(reserves)
    rejected = set(rejected)
    check(rejected <= {r["id"] for r in original}, "replacement requires a ranked CVE")
    reserves = [r for r in reserves if r["id"] not in rejected]
    slots, changes = [], []
    for pos, row in enumerate(panel, 1):
        if row["id"] in rejected:
            replacement = reserves.pop(0) if reserves else None
            changes.append(dict(position=pos, removed=row["id"], added=replacement and replacement["id"]))
            row = replacement
        if row:
            slots.append(dict(row, position=pos))
    selected = [rows[r["id"]] for r in slots]
    bands = Counter(severity(r) for r in selected)
    coverage = {key: dict(Counter(r[key] for r in selected)) for key in ("application", *DIMENSIONS)}
    return dict(profile="application-selection-v1", catalogue=catalogue,
                input_sha256=hashlib.sha256(raw).hexdigest(), inventory=len(rows),
                evidence_digests_checked=evidence is not None,
                exclusions=Counter(r["excluded"] for r in rows.values() if "excluded" in r),
                primary=slots, reserves=reserves, removed=sorted(rejected), replacements=changes,
                unranked=sorted(set(rows) - {r["id"] for r in original}
                                - {c for c, r in rows.items() if "excluded" in r}),
                coverage=coverage, severity=bands, critical_shortfall=max(0, CRITICAL_GOAL - bands["Critical"]),
                application_shortfall=PRIMARY - len(coverage["application"]),
                primary_shortfall=PRIMARY - len(slots), initial_reserve_shortfall=reserve_shortfall)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--evidence", type=Path, help="check one private evidence line per register entry")
    parser.add_argument("--remove", action="append", default=[], metavar="CVE",
                        help="exclude this primary or reserve from the frozen selection (repeatable)")
    args = parser.parse_args()
    try:
        result = report(args.inventory.read_bytes(), args.remove, args.evidence)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(bool(result["primary_shortfall"] or result["initial_reserve_shortfall"]))


if __name__ == "__main__":
    raise SystemExit(main())
