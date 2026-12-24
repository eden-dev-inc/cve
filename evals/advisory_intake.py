#!/usr/bin/env python3
"""Private pre-registration evidence checks. Never generate requests or approve a case."""
import argparse
import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import advisory
import bench as b
import request_sets as sets
import sdk_evaluator as sdk
from bench import require
from request_sets import pin


def normalized(value):
    require(isinstance(value, str) and value.strip(), "missing distinction")
    return " ".join(value.casefold().split())


def distinct(seen, key, message):
    require(key not in seen, message)
    seen.add(key)


def pool(root, case, seed, seen):
    """Validate both splits, including the 540 observations outside the scoring panel."""
    rows = sets.load(root/"requests"/(case+".json"))
    answers = sets.load(root/"answers"/(case+".json"))
    groups = sets.validate(rows, answers, False)
    families = collections.defaultdict(set)
    pairs = collections.defaultdict(list)
    for row in rows:
        request = row["request"]
        require(request["complete"] == (row["role"] != "incomplete"), "wrong completeness")
        distinct(seen, ("wire", pin(sdk.encode_request(request))), "repeated HTTP observation")
        group = sets.STRATA[row["role"]].index(row["stratum"])
        families[row["split"], group].add(row["family"])
        pairs[row["pair"]].append(group)
    require(all(len(names) == (1 if split == "practice" else 4)
                for (split, _), names in families.items()) and
            len(set.union(*families.values())) == 25, "invalid family allocation")
    require(all(len(set(gs)) == 1 and len(gs) == (4 if gs[0] == 0 else 3)
                for gs in pairs.values()), "unmatched observations")
    selected = sets.select_hidden(groups["hidden"], case, seed)
    sdk.validate_panel(selected)
    return pin([rows, answers]), answers, selected


def pending(count):
    return dict(compared=0, missing=count, disagreements=None)


def compare(decisions, truth):
    require(type(decisions) is dict and decisions.keys() <= truth.keys(), "unknown observation")
    disagreements = []
    for key, value in decisions.items():
        require(value in ("continue", "refuse", "need_more"), "unknown decision")
        if value != truth[key]:
            disagreements.append(key)
    return dict(compared=len(decisions), missing=len(truth)-len(decisions),
                disagreements=sorted(disagreements) if decisions else None)


def supporting_records(root, support, seen):
    """Check local evidence by content and locator, with no network lookups."""
    verified = set()
    decisions = {}
    for key, row in support["rows"].items():
        b.exact(row, "record_sha256 locator distinction outcome")
        digest = b.sha(row["record_sha256"])
        if digest not in verified:
            raw = b.read(root/"records"/digest, sets.MAX_BYTES)
            require(raw and b.digest(raw) == digest, "changed offline record")
            verified.add(digest)
        distinct(seen, ("record", digest, normalized(row["locator"])), "reused record")
        distinct(seen, ("observation", normalized(support["rule"]), normalized(row["distinction"])),
                 "repeated distinction")
        decisions[key] = row["outcome"]
    return decisions


def inspect(root, case, spec, seed, controls, seen, result):
    """Populate coverage as checks succeed. A digest is available only after reconciliation."""
    result.update(input_sha256=pin(advisory.task(case, spec)), pool=0, practice=0, hidden=0,
                  selected=dict.fromkeys(sets.STRATA, 0), before=pending(640),
                  after=pending(100))
    name = case + ".json"

    def present(directory):
        path = root/directory/name
        require(path.is_file(), "missing " + directory + "/" + name)
        return path

    disclosure = b.read(present("disclosures"))
    require(disclosure.strip(), "empty disclosure")
    result["disclosure_sha256"] = b.digest(disclosure)
    present("requests")
    present("answers")
    pool_digest, answers, selected = pool(root, case, seed, seen)
    result.update(pool=640, practice=128, hidden=512, pool_sha256=pool_digest,
                  selected=dict(collections.Counter(r["role"] for r in selected)),
                  panel_sha256=pin(dict(hidden=selected)))
    basis = b.read(present("basis"))
    advisory.validate_basis(basis, spec, selected, controls)
    source = json.loads(disclosure, object_pairs_hook=b.unique)
    require(source["id"] == case and
            (controls or source["source"] == json.loads(basis)["source"]),
            "wrong issuer reference")
    result["basis_sha256"] = b.digest(basis)
    support = sets.load(present("support"))
    b.exact(support, "kind disclosure_sha256 rule rows")
    require(support["kind"] == ("control" if controls else "advisory"), "wrong evidence kind")
    require(support["disclosure_sha256"] == result["disclosure_sha256"], "changed disclosure")
    distinct(seen, ("rule", normalized(support["rule"])), "repeated rule")
    require(type(support["rows"]) is dict, "missing support rows")
    result["before"] = compare(supporting_records(root, support, seen), answers)
    assessment = sets.load(present("assessments"))
    b.exact(assessment, "reviewer decisions")
    result["reviewer"] = b.label(assessment["reviewer"])
    result["after"] = compare(assessment["decisions"],
                              {pin(r["request"]): r["expected"] for r in selected})
    for phase in ("before", "after"):
        summary = result[phase]
        require(summary["missing"] == 0 and summary["disagreements"] == [],
                "missing evidence or disagreement " + phase + " review")
    result["evidence_sha256"] = pin([pool_digest, support, assessment])


def verify(root, plan):
    """Re-read the entire private pool against the previously verified approval."""
    seen = set()
    for case, spec in plan["cases"].items():
        result = {}
        inspect(root, case, spec, plan["seed"], plan["controls_only"], seen, result)
        review = plan["approval"][case]
        for field in ("input_sha256", "panel_sha256", "basis_sha256", "evidence_sha256", "reviewer"):
            require(result[field] == review[field], "changed reviewed material " + field)


def audit(root, cohort, inventory, seed, controls):
    cases = sets.load(root/"cases.json")
    sets.check_suite(cohort, cases, sets.ADVISORY)
    groups = sets.load(inventory)
    sets.check_partition(dict(cohorts=groups, cohort=cohort, cases=cases, controls_only=controls,
                              cohorts_sha256=pin(groups)))
    results, seen = {}, set()
    for case, spec in sorted(cases.items()):
        entry = results[case] = {}
        try:
            inspect(root, case, spec, seed, controls, seen, entry)
        except FileNotFoundError as exc:
            entry["blocked"] = "missing " + str(Path(exc.filename).relative_to(root))
        except (ValueError, OSError, TypeError, KeyError, AttributeError) as exc:
            entry["blocked"] = str(exc)
    return dict(cohort=cohort, seed=seed, controls_only=controls, cohorts_sha256=pin(groups),
                blocked=sum("blocked" in r for r in results.values()), cases=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bank", type=Path, required=True)
    parser.add_argument("--cohort", choices=["advisory-pilot", "full"], required=True)
    parser.add_argument("--cohorts", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=4839)
    parser.add_argument("--controls-only", action="store_true")
    args = parser.parse_args()
    report = audit(args.bank, args.cohort, args.cohorts, args.seed, args.controls_only)
    print(json.dumps(report, sort_keys=True, indent=2))
    sys.exit(1 if report["blocked"] else 0)
